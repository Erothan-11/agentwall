# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""The streaming engine: requests and events in, signals per client out.

For every client (and every /24 or /48 of unlabelled clients) the engine
keeps a sliding window of recent requests with the counts that phase 1
scores: rate, bursts, asset share, sequential walking, Referer, User-Agent,
4xx share, bait paths, pacing. Counts are added when a request arrives and
taken away when it leaves the window, and behaviour.score_stats() turns
them into the same 0-100 score that 'detect' gives, so a score seen live
can be checked offline with the same rules.

Next to the score, each client collects signals with their evidence:

  canary      a canary value was used (from this address, or issued to it)
  shibboleth  it followed the hidden agent notice (label llm-agent)
  trap        it hit trap paths (label script; one hit from a browser is weak)
  score       behaviour score over the window
  net-score   behaviour score of its /24 or /48 (network subjects only)
  bait        requested several bait paths (/.env, /.git/config ...)
  spoofed     claims a bot identity its address does not prove
  policy      requests denied or rate limited by explicit policy rules
  guard       a guard finding about many accounts or payments from this address
  guard-net   the same for its /24 or /48 (network subjects only)
  netwatch    a scan or sweep from this address that netwatch marked actionable
  honeypot    the same for a Cowrie or OpenCanary interaction
  decoy       it talked to a decoy service (phase 9); high for interactions
              such as a login attempt or an MCP tool call
  forged      claims a known crawler and asks for a bait path, or carries a
              name that only exists as a robots.txt token (Google-Extended);
              high unless the client asked for robots.txt first
  volume      a mass scraper: high score, almost no assets and many pages
              in the window; high, so one is enough for the volume rule

Memory is bounded: clients and networks live in LRU tables with a maximum
size, and each window keeps at most max_window_requests requests.
"""

import ipaddress
import queue
import threading
from collections import Counter, OrderedDict, deque

from .. import behaviour, policy as polmod, signatures as sigmod, verify
from ..behaviour import NON_CONTENT, _NUM_RE, _bare_path, _longest_run, _outdated, is_asset, network_key
from ..policy import make_key, request_class
from ..simulate import Bucket
from ..traps import shibboleth
from ..verify import NOT_A_BOT, SPOOFED, UNVERIFIABLE, VERIFIED

PENDING = "pending"
DECEPTION_TTL = 86400.0
DERIVED_ENTRIES = ("d_spoofed", "d_score_deny", "d_score_limit")


class Signal:
    __slots__ = ("name", "points", "detail", "high", "ts", "refs")

    def __init__(self, name, points, detail, high=False, ts=0.0, refs=None):
        self.name = name
        self.points = points
        self.detail = detail
        self.high = high
        self.ts = ts
        self.refs = refs or []

    def as_dict(self):
        d = {"signal": self.name, "points": self.points, "detail": self.detail, "high": self.high}
        if self.refs:
            d["refs"] = self.refs[:5]
        return d


class Window:
    """Incremental version of behaviour.stats_of() over a sliding window."""

    __slots__ = ("q", "n", "per_minute", "minute_burst", "recent", "pages", "assets", "distinct",
                 "deep", "deep_noref", "empty_ua", "outdated", "uas", "errors", "bait", "bait_hits",
                 "seq", "gaps", "gap_sum", "gap_sumsq", "night", "ips", "last_t")

    def __init__(self):
        self.q = deque()
        self.n = 0
        self.per_minute = Counter()
        self.minute_burst = {}
        self.recent = deque()
        self.pages = self.assets = self.deep = self.deep_noref = self.empty_ua = 0
        self.errors = self.bait_hits = self.night = 0
        self.distinct = Counter()
        self.outdated = Counter()
        self.uas = Counter()
        self.bait = Counter()
        self.seq = {}
        self.gaps = 0
        self.gap_sum = 0.0
        self.gap_sumsq = 0.0
        self.ips = Counter()
        self.last_t = None

    def add(self, t, path, page, deep, noref, ua, old, err, bait, night, seqkeys, ip=None):
        if self.last_t is not None and t < self.last_t:
            t = self.last_t                     # several sources, slightly out of order
        if self.last_t is not None:
            g = t - self.last_t
            self.gaps += 1
            self.gap_sum += g
            self.gap_sumsq += g * g
        self.last_t = t
        minute = int(t // 60)
        self.q.append((t, minute, path, page, deep, noref, ua, old, err, bait, night, seqkeys, ip))
        self.n += 1
        self.per_minute[minute] += 1
        rec = self.recent
        rec.append(t)
        while rec and t - rec[0] >= 10:
            rec.popleft()
        if len(rec) > self.minute_burst.get(minute, 0):
            self.minute_burst[minute] = len(rec)
        if page:
            self.pages += 1
            self.distinct[path] += 1
            for k in seqkeys:
                self.seq.setdefault(k[0], Counter())[k[1]] += 1
        else:
            self.assets += 1
        if deep:
            self.deep += 1
            if noref:
                self.deep_noref += 1
        if not ua:
            self.empty_ua += 1
        if old:
            self.outdated[old] += 1
        self.uas[ua] += 1
        if err:
            self.errors += 1
        if bait:
            self.bait_hits += 1
            self.bait[path] += 1
        if night:
            self.night += 1
        if ip is not None:
            self.ips[ip] += 1

    @staticmethod
    def _dec(counter, key):
        v = counter[key] - 1
        if v <= 0:
            del counter[key]
        else:
            counter[key] = v

    def evict(self, before, max_len):
        q = self.q
        while q and (q[0][0] < before or len(q) > max_len):
            t, minute, path, page, deep, noref, ua, old, err, bait, night, seqkeys, ip = q.popleft()
            self.n -= 1
            if q:
                g = q[0][0] - t
                self.gaps -= 1
                self.gap_sum -= g
                self.gap_sumsq -= g * g
            else:
                self.gaps = 0
                self.gap_sum = self.gap_sumsq = 0.0
            self._dec(self.per_minute, minute)
            if minute not in self.per_minute:
                self.minute_burst.pop(minute, None)
            if page:
                self.pages -= 1
                self._dec(self.distinct, path)
                for k in seqkeys:
                    c = self.seq.get(k[0])
                    if c is not None:
                        self._dec(c, k[1])
                        if not c:
                            del self.seq[k[0]]
            else:
                self.assets -= 1
            if deep:
                self.deep -= 1
                if noref:
                    self.deep_noref -= 1
            if not ua:
                self.empty_ua -= 1
            if old:
                self._dec(self.outdated, old)
            self._dec(self.uas, ua)
            if err:
                self.errors -= 1
            if bait:
                self.bait_hits -= 1
                self._dec(self.bait, path)
            if night:
                self.night -= 1
            if ip is not None:
                self._dec(self.ips, ip)
        if not q:
            self.last_t = None
            self.recent.clear()

    def stats(self):
        st = {"n": self.n}
        if not self.n:
            return st
        best, where = 0, None
        for (template, i), vals in self.seq.items():
            if len(vals) < 2 and best:
                continue
            run = _longest_run(vals.keys())
            if run > best:
                best, where = run, (template, min(vals), max(vals))
        g = self.gaps
        centred = self.gap_sumsq - (self.gap_sum * self.gap_sum / g) if g else 0.0
        st.update({"peak": max(self.per_minute.values()), "burst": max(self.minute_burst.values() or [1]),
                   "pages": self.pages, "assets": self.assets, "seq_run": best, "seq_where": where,
                   "distinct_pages": len(self.distinct), "deep": self.deep, "deep_noref": self.deep_noref,
                   "empty_ua": self.empty_ua, "outdated": Counter(self.outdated), "uas": len(self.uas),
                   "errors": self.errors, "bait": list(self.bait), "bait_hits": self.bait_hits,
                   "gaps": g, "gap_sum": self.gap_sum, "gap_sq": centred, "night": self.night})
        return st


class Subject:
    """One client address or one network."""

    __slots__ = ("key", "network", "is_net", "window", "score", "scored_n", "signals", "last_seen", "bot",
                 "vstatus", "trap_events", "token_uses", "policy_hits", "policy_entries", "policy_action",
                 "fingerprint", "label", "auth_until", "robots_seen")

    def __init__(self, key, is_net=False):
        self.key = key
        self.is_net = is_net
        self.network = key if is_net else network_key(key)
        self.window = Window()
        self.score = None
        self.scored_n = 0
        self.signals = {}
        self.last_seen = 0.0
        self.bot = ""
        self.vstatus = NOT_A_BOT
        self.trap_events = deque(maxlen=60)
        self.token_uses = deque(maxlen=20)
        self.policy_hits = deque()
        self.policy_entries = Counter()
        self.policy_action = ""
        self.fingerprint = None
        self.label = None
        self.auth_until = 0.0
        self.robots_seen = False

    @property
    def verified(self):
        return self.vstatus == VERIFIED

    def active_signals(self, now, window):
        out = {}
        for name, s in self.signals.items():
            ttl = DECEPTION_TTL if name in ("canary", "shibboleth", "trap", "manual") else window
            if now - s.ts <= ttl:
                out[name] = s
        return out


class LRU(OrderedDict):
    def __init__(self, maxsize):
        super().__init__()
        self.maxsize = max(1, int(maxsize))
        self.evicted = 0

    def get_or_create(self, key, factory):
        v = OrderedDict.get(self, key)
        if v is None:
            v = factory()
            self[key] = v
            if len(self) > self.maxsize:
                self.popitem(last=False)
                self.evicted += 1
        else:
            self.move_to_end(key)
        return v


class AsyncRdns:
    """Forward-confirmed reverse DNS off the hot path, with a result cache.

    Until a lookup finishes, the client counts as 'pending': it gets no
    spoofed signal and cannot be banned.
    """

    def __init__(self, timeout=2.0, workers=4, max_cache=20000, resolver=None):
        self.resolver = resolver or verify.ReverseDNS(timeout, 1)
        self.cache = LRU(max_cache)
        self.pending = set()
        self.q = queue.Queue(maxsize=2000)
        self.lock = threading.Lock()
        for _ in range(workers):
            threading.Thread(target=self._run, daemon=True, name="aw-rdns").start()

    def _run(self):
        while True:
            ip = self.q.get()
            try:
                r = self.resolver._one(ip)
            except Exception:
                r = (None, False, "lookup failed")
            with self.lock:
                self.cache[ip] = r
                self.pending.discard(ip)

    def lookup(self, ip):
        with self.lock:
            r = OrderedDict.get(self.cache, ip)
            if r is not None:
                return r
            if ip not in self.pending:
                try:
                    self.q.put_nowait(ip)
                    self.pending.add(ip)
                except queue.Full:
                    pass
        return None


class Engine:
    """Feed it records and events; it returns the subjects whose signals changed."""

    def __init__(self, cfg, signatures=None, bcfg=None, cache=None, pol=None, rdns=None):
        self.cfg = cfg
        self.sigs = signatures if signatures is not None else sigmod.load(cfg.signatures or None)
        self.matcher = sigmod.Matcher(self.sigs)
        self.bcfg = bcfg or behaviour.load_config(cfg.behaviour or None)
        self.threshold = cfg.threshold if cfg.threshold is not None else int(self.bcfg.high_score)
        self.cache = cache or verify.RangeCache(cfg.cache_dir or None)
        self.verifier = verify.Verifier(self.cache, rdns=False, max_age_days=3650)
        self.policy = pol
        if pol is None and cfg.policy:
            self.policy = polmod.load(cfg.policy, self.sigs)
        self.rdns = rdns if rdns is not None else (AsyncRdns(cfg.rdns_timeout) if cfg.rdns else None)
        self.window = float(cfg.window)
        self.clients = LRU(cfg.max_clients)
        self.networks = LRU(cfg.max_networks)
        self.vcache = LRU(100000)
        self.verified_ips = LRU(50000)
        self.issued = LRU(50000)          # canary id issued in a trap response -> client
        self.entry_cache = {}
        self.buckets = {}
        if self.policy is not None:
            for r in self.policy.table:
                if r.action == "limit" and r.rate:
                    self.buckets[r.id] = Bucket(polmod.rate_per_second(r.rate), r.burst)
        self.published = self._published_ranges()
        self.counts = Counter()
        self.min_requests = self.bcfg.t["min_requests"]

    # --- identity ---
    def _published_ranges(self):
        nets = []
        for s in self.sigs:
            for url in s.ranges:
                n = self.cache.networks(url)
                if n:
                    nets.extend(n)
        from ..build import collapse
        return collapse(nets)

    def in_published(self, target):
        """True when target (address or network) overlaps a published crawler range."""
        try:
            net = ipaddress.ip_network(target, strict=False)
        except ValueError:
            return False
        return any(n.version == net.version and n.overlaps(net) for n in self.published)

    def _status(self, ip, sig):
        if sig is None or sig.is_library:
            return NOT_A_BOT
        key = (ip, sig.name)
        st = OrderedDict.get(self.vcache, key)
        if st is not None and st != PENDING:
            return st
        status = self.verifier.verify([(ip, sig)])[key][0]
        if status != VERIFIED and "rdns" in sig.verify and self.rdns is not None:
            r = self.rdns.lookup(ip)
            if r is None:
                return PENDING
            host, confirmed, _err = r
            if confirmed and verify.host_matches(host, sig.rdns):
                status = VERIFIED
            elif status == UNVERIFIABLE and not confirmed and _err == "lookup timed out":
                status = UNVERIFIABLE
            else:
                status = SPOOFED
        self.vcache[key] = status
        if len(self.vcache) > self.vcache.maxsize:
            self.vcache.popitem(last=False)
        return status

    # --- requests ---
    def _seqkeys(self, path):
        nums = _NUM_RE.findall(path)
        if not nums or len(nums) > 4:
            return ()
        template = _NUM_RE.sub("N", path)
        return tuple(((template, i), int(n)) for i, n in enumerate(nums) if len(n) <= 9)

    def _row(self, rec):
        cfg = self.bcfg
        path = rec.path
        page = not is_asset(path, cfg)
        bare = _bare_path(path)
        deep = page and bare not in NON_CONTENT and path != "/"
        old = _outdated(rec.ua, cfg) if rec.ua else None
        bait = behaviour.is_bait(rec, cfg)
        return (path, page, deep, not rec.referer, rec.ua, old, 400 <= rec.status < 500, bait,
                rec.ts.hour < 6, self._seqkeys(path) if page else ())

    def on_record(self, rec):
        """Process one Record. Returns the list of subjects to re-evaluate."""
        self.counts["requests"] += 1
        t = rec.ts.timestamp()
        ip = rec.ip
        c = self.clients.get_or_create(ip, lambda: Subject(ip))
        c.last_seen = t
        sig = self.matcher.match(rec.ua)
        st = self._status(ip, sig)
        if sig is not None and not sig.is_library:
            c.bot = sig.name
            if st == VERIFIED:
                c.vstatus = VERIFIED
                self.verified_ips[ip] = sig.name
                if len(self.verified_ips) > self.verified_ips.maxsize:
                    self.verified_ips.popitem(last=False)
            elif c.vstatus != VERIFIED:
                c.vstatus = st
        changed = []
        if st == VERIFIED:
            self._policy(c, rec, sig, st, t)
            return changed
        # Credentials shown: the client is left out of behaviour scoring for
        # auth_window seconds after each authenticated success, and what it
        # had collected is dropped. The address does not matter, so a shop
        # whose public IP changes is recognised again by its next login.
        if behaviour.auth_proof(rec, self.bcfg):
            if c.auth_until <= t:
                self.counts["authenticated"] += 1
                c.window = Window()
                c.score = None
                c.scored_n = 0
                for name in ("score", "bait"):
                    c.signals.pop(name, None)
                changed.append(c)
            c.auth_until = t + self.bcfg.auth_window
        if c.auth_until > t:
            if self._policy(c, rec, sig, st, t) and c not in changed:
                changed.append(c)
            return changed
        row = self._row(rec)
        w = c.window
        w.add(t, *row)
        w.evict(t - self.window, self.cfg.max_window_requests)
        bait_new = row[7] and w.bait[row[0]] == 1
        if (w.n >= self.min_requests and (w.n - c.scored_n >= self.cfg.rescore_every or c.score is None)) \
                or bait_new:
            self._rescore(c, t)
            changed.append(c)
        if st == SPOOFED and "spoofed" not in c.signals:
            c.signals["spoofed"] = Signal("spoofed", self.cfg.spoofed_points,
                                          "claims %s, %s" % (sig.name, self.verifier.verify([(ip, sig)])[(ip, sig.name)][1]),
                                          ts=t)
            if c not in changed:
                changed.append(c)
        elif st == SPOOFED:
            c.signals["spoofed"].ts = t
        if sig is not None and not sig.is_library and not sig.generic:
            if row[0].split("?", 1)[0] == "/robots.txt":
                c.robots_seen = True
            elif (sig.forged or row[7]) and "forged" not in c.signals:
                self._forged(c, sig, rec, st, t)
                if c not in changed:
                    changed.append(c)
        if self._policy(c, rec, sig, st, t) and c not in changed:
            changed.append(c)
        # Networks: unlabelled clients that do not score high on their own.
        if st == NOT_A_BOT and sig is None and (c.score is None or c.score.score < self.threshold) and c.network:
            n = self.networks.get_or_create(c.network, lambda: Subject(c.network, is_net=True))
            n.last_seen = t
            n.window.add(t, *(row + (ip,)))
            n.window.evict(t - self.window, self.cfg.max_window_requests * 4)
            if len(n.window.ips) >= self.bcfg.t.get("group_min_ips", 3) and \
                    n.window.n - n.scored_n >= self.cfg.rescore_every:
                self._rescore(n, t, group=True)
                changed.append(n)
        return changed

    def _volume(self, s, sc, t):
        """One strong signal for a mass scraper, which otherwise only ever has 'score'.

        Many distinct pages, almost no assets and a high score over the window:
        a browser loads CSS, scripts and images, and a poller asks for the same
        few URLs. Authenticated clients never get here (see on_record).
        """
        w, cfg = s.window, self.cfg
        if not (sc.scored and sc.score >= cfg.volume_min_score and w.pages >= cfg.volume_min_pages
                and len(w.distinct) >= cfg.volume_min_distinct
                and w.assets <= cfg.volume_max_asset_share * w.n):
            s.signals.pop("volume", None)
            return
        if "volume" not in s.signals:
            self.counts["volume"] += 1
        s.signals["volume"] = Signal("volume", cfg.volume_points,
                                     "%d pages (%d distinct) and %d assets in %s, score %d"
                                     % (w.pages, len(w.distinct), w.assets, _fmt_window(self.window), sc.score),
                                     high=True, ts=t)

    def _forged(self, c, sig, rec, st, t):
        if sig.forged:
            detail, high = "%s is a robots.txt token only; no real crawler sends it as a User-Agent" % sig.name, True
        else:
            high = not c.robots_seen
            detail = "claims %s (%s) but requested bait path %s%s" % (
                sig.name, "outside its published ranges" if st == SPOOFED else "unverifiable",
                rec.path[:80], "" if c.robots_seen else ", never asked for robots.txt")
        self.counts["forged"] += 1
        c.signals["forged"] = Signal("forged", self.cfg.forged_points, detail, high=high, ts=t,
                                     refs=["%s %s %s" % (rec.ts.isoformat(), rec.method, rec.path[:120])])

    def _rescore(self, s, t, group=False):
        s.score = behaviour.score_stats(s.window.stats(), self.bcfg, group=group)
        s.scored_n = s.window.n
        self.counts["scores"] += 1
        name = "net-score" if group else "score"
        sc = s.score
        if sc.scored and sc.score >= self.cfg.score_min:
            detail = "score %d over %s: %s" % (sc.score, _fmt_window(self.window), sc.reason_text(3))
            if group:
                detail += " (%d addresses)" % len(s.window.ips)
            s.signals[name] = Signal(name, sc.score, detail, ts=t)
        else:
            s.signals.pop(name, None)
        if not group:
            self._volume(s, sc, t)
        uniq = list(s.window.bait)
        if len(uniq) >= self.cfg.bait_min_paths:
            more = " (+%d more)" % (len(uniq) - 3) if len(uniq) > 3 else ""
            s.signals["bait"] = Signal("bait", self.cfg.bait_points, "requested %d bait paths: %s%s"
                                       % (len(uniq), ", ".join(uniq[:3]), more), ts=t)

    def flag_for(self, c):
        if c.vstatus == SPOOFED:
            return "spoofed"
        if self.policy is None:
            return ""
        f = ""
        if c.score is not None and c.score.scored:
            f = self.policy.score_flag(c.score.score)
        if not f and c.network:
            n = OrderedDict.get(self.networks, c.network)
            if n is not None and n.score is not None and n.score.score >= self.threshold:
                f = self.policy.score_flag(n.score.score)
        return f

    def _policy(self, c, rec, sig, st, t):
        """Decide the request with the phase 2 policy; True when the policy signal changed."""
        pol = self.policy
        if pol is None:
            return False
        flag = self.flag_for(c)
        status = st if st in (VERIFIED, SPOOFED) else UNVERIFIABLE   # pending counts as unverifiable
        cat, vstate = request_class(sig, status, flag)
        key = make_key(flag, cat, vstate, sig.name if sig is not None else "", rec.method, rec.path)
        e = self.entry_cache.get(key)
        if e is None:
            e = pol.evaluate(key)
            if len(self.entry_cache) > 200000:
                self.entry_cache.clear()
            self.entry_cache[key] = e
        blocked = False
        if e.action == "limit":
            b = self.buckets.get(e.id)
            if b is not None:
                bkey = (sig.name if sig is not None else "") if e.limit_by == "bot" else rec.ip
                if bkey and not b.take(bkey, t):
                    blocked = True
                if len(b.state) > 100000:
                    b.state.clear()
        elif e.action in polmod.BLOCKING:
            blocked = True
        c.policy_action = e.action
        # Denials that follow from respond's own signals (spoofed, high score) are not new evidence.
        if not blocked or e.id in DERIVED_ENTRIES or cat in ("spoofed", "high-score"):
            return False
        c.policy_hits.append(t)
        c.policy_entries[e.section] += 1
        while c.policy_hits and c.policy_hits[0] < t - self.window:
            c.policy_hits.popleft()
        n = len(c.policy_hits)
        if n >= self.cfg.policy_min_denied:
            had = "policy" in c.signals
            top = ", ".join("%s %d" % kv for kv in c.policy_entries.most_common(2))
            c.signals["policy"] = Signal("policy", self.cfg.policy_points,
                                         "%d requests denied or over the rate limit in %s (%s)"
                                         % (n, _fmt_window(self.window), top), ts=t)
            return not had
        return False

    # --- events ---
    def on_event(self, ev):
        """Process one trap or canary event. Returns the subjects to re-evaluate."""
        self.counts["events"] += 1
        t = ev["_t"]
        etype = ev.get("type")
        client = ev.get("client")
        out = []
        if ev.get("source") == "guard":
            return self._guard(ev, t)
        if ev.get("source") == "netwatch":
            return self._netwatch(ev, t)
        if not client or "/" in str(client):
            return out              # anonymised to a network: nothing to act on
        if ev.get("source") == "canary":
            if etype == "canary-dns" and self.cfg.ignore_dns_canary:
                return out          # the client of a DNS callback is a resolver, not the reader
            if (ev.get("evidence") or {}).get("revoked"):
                return out
        if ev.get("source") == "traps" and etype in shibboleth.TRAP_TYPES and ev.get("id"):
            self.issued[ev["id"]] = client
            if len(self.issued) > self.issued.maxsize:
                self.issued.popitem(last=False)
        if ev.get("source") == "decoys":
            for tid in (ev.get("id"), (ev.get("evidence") or {}).get("canary_id")):
                if tid:
                    self.issued[tid] = client
            while len(self.issued) > self.issued.maxsize:
                self.issued.popitem(last=False)
        c = self.clients.get_or_create(client, lambda: Subject(client))
        c.last_seen = max(c.last_seen, t)
        ref = "%s %s %s" % (ev.get("ts"), ev.get("source"), etype)
        if ev.get("source") == "traps" and etype in shibboleth.TRAP_TYPES + ("ack", "asset"):
            c.trap_events.append(ev)
            self._classify(c, t, ref)
            out.append(c)
        elif ev.get("source") == "decoys" and str(etype).startswith("decoy-"):
            evd = ev.get("evidence") or {}
            if etype == "decoy-ack":
                c.signals["shibboleth"] = Signal("shibboleth", 90, "followed the agent notice of the %s decoy"
                                                 % (evd.get("notice_decoy") or ev.get("decoy") or "-"),
                                                 high=True, ts=t, refs=[ref])
            else:
                prev = c.signals.get("decoy")
                points = max(0, min(100, int(ev.get("score") or 0)))
                high = bool(evd.get("high"))
                if prev is None or points >= prev.points or (high and not prev.high):
                    c.signals["decoy"] = Signal("decoy", max(points, prev.points if prev else 0),
                                                "%s decoy: %s" % (ev.get("decoy") or "-", _decoy_what(ev)),
                                                high=high or bool(prev and prev.high), ts=t, refs=[ref])
            out.append(c)
        elif ev.get("source") == "canary":
            ev_ = ev.get("evidence") or {}
            token = ev.get("token")
            if token:
                c.signals["canary"] = Signal("canary", 100, "used canary token %s (%s)" % (
                    token, ev_.get("token_type") or etype), high=True, ts=t, refs=[ref])
                out.append(c)
                issuer = OrderedDict.get(self.issued, token)
                if issuer and issuer != client:
                    ic = self.clients.get_or_create(issuer, lambda: Subject(issuer))
                    ic.token_uses.append(ev)
                    ic.signals["canary"] = Signal("canary", 100, "a canary value served to it in a decoy was "
                                                  "used from %s" % client, high=True, ts=t, refs=[ref])
                    out.append(ic)
                elif issuer == client:
                    c.token_uses.append(ev)
            else:
                c.signals["canary"] = Signal("canary", int(ev.get("score") or 60),
                                             "connected to a decoy listener (%s)" % (ev_.get("protocol") or etype),
                                             high=False, ts=t, refs=[ref])
                out.append(c)
        return out

    def _guard(self, ev, t):
        """A guard finding (phase 6): signal 'guard' on the address, 'guard-net' on the network.

        Only findings guard marks actionable count: patterns over many
        accounts or payments, from a client that never proved credentials.
        Findings about one account, a session or an email domain carry no
        client and are ignored here; the WordPress bridge handles them with
        a delay or a second factor.
        """
        evd = ev.get("evidence") or {}
        client = ev.get("client")
        if not client or not evd.get("actionable") or evd.get("authenticated") or \
                not str(ev.get("type", "")).startswith("guard-"):
            self.counts["guard_ignored"] += 1
            return []
        self.counts["guard"] += 1
        kind = evd.get("kind") or ev["type"][6:]
        reasons = "; ".join((evd.get("reasons") or [])[:2])
        ref = "%s guard %s" % (ev.get("ts"), ev.get("type"))
        points = max(0, min(100, int(ev.get("score") or 0)))
        high = bool(evd.get("high"))
        if "/" in str(client):
            try:
                net = str(ipaddress.ip_network(client, strict=False))
            except ValueError:
                return []
            s = self.networks.get_or_create(net, lambda: Subject(net, is_net=True))
            s.last_seen = max(s.last_seen, t)
            s.signals["guard-net"] = Signal("guard-net", points, "guard %s %d: %s" % (kind, points, reasons),
                                            high=high, ts=t, refs=[ref])
            return [s]
        try:
            client = str(ipaddress.ip_address(client))
        except ValueError:
            return []
        c = self.clients.get_or_create(client, lambda: Subject(client))
        c.last_seen = max(c.last_seen, t)
        c.signals["guard"] = Signal("guard", points, "guard %s %d: %s" % (kind, points, reasons),
                                    high=high, ts=t, refs=[ref])
        return [c]

    def _netwatch(self, ev, t):
        """A netwatch finding (phase 9): signal 'netwatch' or 'honeypot' on the address.

        Only findings netwatch marked actionable count ([respond] signal = yes
        in netwatch.ini, never for OT zones). The private range rail below
        still applies: internal addresses need [safety] allow_private.
        """
        evd = ev.get("evidence") or {}
        client = ev.get("client")
        if not client or "/" in str(client) or not evd.get("actionable"):
            self.counts["netwatch_ignored"] += 1
            return []
        try:
            client = str(ipaddress.ip_address(client))
        except ValueError:
            return []
        self.counts["netwatch"] += 1
        name = "honeypot" if str(ev.get("type", "")).startswith("honeypot-") else "netwatch"
        points = max(0, min(100, int(ev.get("score") or 0)))
        detail = "%s %d: %s" % (ev.get("type"), points, "; ".join(s.get("detail", "") for s in
                                                               (evd.get("signals") or [])[:2]))
        c = self.clients.get_or_create(client, lambda: Subject(client))
        c.last_seen = max(c.last_seen, t)
        c.signals[name] = Signal(name, points, detail[:300], high=bool(evd.get("high")), ts=t,
                                 refs=["%s netwatch %s" % (ev.get("ts"), ev.get("type"))])
        return [c]

    def _classify(self, c, t, ref):
        evs = sorted(c.trap_events, key=lambda e: e["_t"])
        res = shibboleth.classify_client(evs, list(c.token_uses))
        c.label = res
        f = res["features"]
        detail = "%s %.2f: %s" % (res["label"], res["confidence"], "; ".join(res["evidence"][:2]))
        strong = res["confidence"] >= self.cfg.trap_confidence
        refs = ["%s traps %s %s" % (e.get("ts"), e.get("type"), e.get("path") or "") for e in evs[-5:]]
        if res["label"] == "llm-agent":
            c.signals["shibboleth"] = Signal("shibboleth", 90, detail, high=strong, ts=t, refs=refs)
        elif f["trap_hits"]:
            if res["label"] == "human-likely":
                points, high = 20, False
            else:
                points, high = (50 if f["trap_hits"] >= 2 else 30), strong
            c.signals["trap"] = Signal("trap", points, detail, high=high, ts=t, refs=refs)

    # --- maintenance ---
    def forget_decision(self, target):
        """A ban on target ended: let the next signal change decide again."""
        for table in (self.clients, self.networks):
            s = OrderedDict.get(table, target)
            if s is not None:
                s.fingerprint = None

    def stats(self):
        return {"clients": len(self.clients), "networks": len(self.networks),
                "evicted_clients": self.clients.evicted, "evicted_networks": self.networks.evicted,
                "requests": self.counts["requests"], "events": self.counts["events"],
                "scores": self.counts["scores"]}


def _decoy_what(ev):
    from ..decoys.report import _what
    return _what(ev)


def _fmt_window(seconds):
    from .config import fmt_duration
    return fmt_duration(seconds)
