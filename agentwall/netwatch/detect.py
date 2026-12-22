# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Scan and lateral movement detection over flows.

Every flow is reduced to (time, destination, port, failed) under its
source. Per source, one pass with a sliding window (default 10 minutes)
keeps the distinct hosts per port, ports per host, host:port pairs,
internal peers and hosts reached on management or OT ports, and remembers
the peak of each; a second pass with a long window (default 24 hours)
finds slow scans. Findings:

  hscan     one port, many hosts (horizontal)
  vscan     one host, many ports (vertical)
  block     many hosts and many ports in one window
  slow      many host:port pairs over the long window, mostly failing,
            below the fast thresholds
  sweep     management or OT ports (SSH, RDP, SMB, WinRM, SNMP, Modbus, S7,
            DNP3, EtherNet/IP, BACnet ...) on several hosts
  lateral   an internal host talking to many internal peers, scored up when
            the peak is far above its own usual windows or the source sits
            in a server, DMZ, management or OT zone
  ot        a source outside the OT zones (and not an OT gateway) reaching
            into one

Each finding carries the signals behind its score, the window, samples of
the targets and a timing verdict: machine speed, machine-regular gaps, or
bursts separated by multi-second pauses (the pace of a model choosing its
next step). Internal sources are first-class: nothing here skips private
ranges; allowlists name the scanners and busy servers instead.
"""

import ipaddress
import statistics
from collections import Counter, defaultdict, deque

from .config import NOISE, in_any

AGGREGATED = ("aws-vpc", "azure-nsg", "gcp-vpc")
SAMPLE = 20


class Ev:
    __slots__ = ("t", "dst", "pk", "failed", "answered", "internal", "mgmt", "ot")

    def __init__(self, t, dst, pk, failed, internal, mgmt, ot, answered=False):
        self.t = t
        self.answered = answered
        self.dst = dst
        self.pk = pk
        self.failed = failed
        self.internal = internal
        self.mgmt = mgmt
        self.ot = ot


class Source:
    def __init__(self, addr):
        self.addr = addr
        self.evs = []
        self.dropped = 0
        self.formats = Counter()
        self.devices = Counter()
        self.ot_hits = []          # (t, dst, port, dst zone)
        self.ot_count = 0
        self.integer_times = True
        self.aggregated = False


class Analyser:
    def __init__(self, cfg, sigs):
        self.cfg = cfg
        self.sigs = sigs
        self.sources = {}
        self.stats = Counter()
        self.allowlisted = Counter()
        self.full = False

    # --- input ---
    def add(self, f):
        st = self.stats
        st["flows"] += 1
        try:
            src = ipaddress.ip_address(f.src)
            dst = ipaddress.ip_address(f.dst)
        except ValueError:
            st["bad addresses"] += 1
            return
        if src == dst or in_any(dst, NOISE) or in_any(src, NOISE):
            st["broadcast or multicast"] += 1
            return
        cfg, sigs = self.cfg, self.sigs
        dport = f.dport
        if dport is not None and ((f.proto == "udp" and dport in sigs.discovery) or dport in cfg.ignore_ports):
            st["discovery and ignored ports"] += 1
            return
        if dst.version == 4 and f.proto == "udp" and str(dst).endswith(".255"):
            st["broadcast or multicast"] += 1
            return
        if in_any(src, cfg.scanners) or in_any(src, cfg.monitoring):
            self.allowlisted[str(src)] += 1
            st["allowlisted"] += 1
            return
        if cfg.allowed_pair(src, dst, dport):
            st["allowlisted pairs"] += 1
            return
        if in_any(dst, cfg.destinations) and dport not in sigs.management:
            st["to common servers"] += 1
            return
        key = str(src)
        s = self.sources.get(key)
        if s is None:
            if self.full:
                st["not kept (max_flows)"] += 1
                return
            s = self.sources[key] = Source(key)
        s.formats[f.fmt] += 1
        if f.device:
            s.devices[f.device] += 1
        if f.fmt in AGGREGATED:
            s.aggregated = True
        pk = dport if dport is not None else (f.proto or "ip")
        failed = bool(f.failed or f.syn or f.action == "deny")
        t = f.t if f.t is not None else 0.0
        if t != int(t):
            s.integer_times = False
        dz = cfg.zone(dst)
        sz = cfg.zone(src)
        is_mgmt = dport in sigs.management
        is_ot_port = dport in sigs.ot
        if dz is not None and dz.role == "ot" and (sz is None or sz.role != "ot") and \
                not in_any(src, cfg.ot_gateways):
            s.ot_count += 1
            if len(s.ot_hits) < 5000:
                s.ot_hits.append((t, str(dst), dport, dz.name, failed))
        if len(s.evs) >= cfg.max_per_source:
            s.dropped += 1
            st["not kept (max_per_source)"] += 1
            return
        s.evs.append(Ev(t, str(dst), pk, failed, cfg.is_internal(dst), is_mgmt, is_ot_port,
                        f.failed is False and not failed))
        st["kept"] += 1
        if st["kept"] >= cfg.max_flows:
            self.full = True

    def add_all(self, flows):
        for f in flows:
            self.add(f)

    # --- analysis ---
    def findings(self, only=None):
        out = []
        for key, s in self.sources.items():
            if only and key != only:
                continue
            out.extend(self._source(s)[0])
        out.sort(key=lambda f: (-f["score"], f["client"], f["kind"]))
        return out

    def explain(self, addr):
        s = self.sources.get(addr)
        if s is None:
            return None
        fs, metrics = self._source(s)
        return {"client": addr, "findings": fs, "metrics": metrics}

    def _source(self, s):
        cfg, sigs, T = self.cfg, self.sigs, self.cfg.t
        evs = sorted(s.evs, key=lambda e: e.t)
        src = ipaddress.ip_address(s.addr)
        szone = cfg.zone(src)
        internal = cfg.is_internal(src)
        busy = in_any(src, cfg.busy)
        fast = _sweep(evs, T["window"], cfg, busy)
        slow = _sweep(evs, T["slow_window"], cfg, True, pairs_only=True)
        metrics = {"flows": len(evs), "dropped": s.dropped, "zone": szone.name if szone else "",
                   "role": szone.role if szone else "", "internal": internal, "busy": busy,
                   "formats": dict(s.formats), "devices": [d for d, _ in s.devices.most_common(5)],
                   "window": T["window"], "peaks": {k: v["count"] for k, v in fast.items()},
                   "slow_pairs": slow["pairs"]["count"], "ot_attempts": s.ot_count,
                   "ports": [[sigs.name(p) if isinstance(p, int) else p, n]
                             for p, n in Counter(e.pk for e in evs).most_common(10)],
                   "failed_share": round(sum(1 for e in evs if e.failed) / len(evs), 3) if evs else 0,
                   "peer_windows": fast["peers"].get("history", [])}
        found = []
        base = {"client": s.addr, "zone": metrics["zone"], "role": metrics["role"], "internal": internal,
                "formats": metrics["formats"], "devices": metrics["devices"]}
        initiator = szone is not None and szone.role in ("server", "dmz", "mgmt", "ot")

        def mk(kind, peak, base_pts, threshold, detail, extra):
            w = evs[peak["i0"]:peak["i1"] + 1]
            sig = [{"name": kind, "points": int(base_pts), "detail": detail}]
            ratio = peak["count"] / float(threshold) if threshold else 1
            if ratio > 1:
                pts = int(min(cfg.w["extra_targets"], (ratio - 1) * 10))
                if pts:
                    sig.append({"name": "extra-targets", "points": pts,
                                "detail": "%.1fx the threshold of %d" % (ratio, threshold)})
            nf = sum(1 for e in w if e.failed)
            share = nf / float(len(w)) if w else 0
            if share >= T["failed_ratio"]:
                sig.append({"name": "failed", "points": int(cfg.w["failed"]),
                            "detail": "%d of %d attempts denied, rejected or unanswered (%.0f%%)"
                                      % (nf, len(w), share * 100)})
            na = sum(1 for e in w if e.answered)
            if kind != "lateral" and w and na >= 0.8 * len(w):
                sig.append({"name": "answered", "points": -int(cfg.w["answered"]),
                            "detail": "%d of %d attempts were answered: looks like a client of these hosts, "
                                      "not a probe" % (na, len(w))})
            mg = sorted({e.pk for e in w if e.mgmt and isinstance(e.pk, int)})
            otp = sorted({e.pk for e in w if e.ot and isinstance(e.pk, int)})
            if mg and kind not in ("sweep",):
                sig.append({"name": "management", "points": int(cfg.w["management"]),
                            "detail": "management ports: %s" % ", ".join(sigs.name(p) for p in mg[:8])})
            if otp:
                sig.append({"name": "ot-ports", "points": int(cfg.w["ot_ports"]),
                            "detail": "OT protocol ports: %s" % ", ".join(sigs.name(p) for p in otp[:8])})
            if initiator and kind in ("hscan", "vscan", "block", "sweep", "lateral", "slow"):
                sig.append({"name": "initiator", "points": int(cfg.w["initiator"]),
                            "detail": "source sits in %s zone %s, which should not start such traffic"
                                      % (szone.role, szone.name)})
            tm = timing(w, T, s.integer_times, s.aggregated)
            for name in ("fast", "regular", "paced"):
                if tm.get(name):
                    sig.append({"name": name, "points": int(cfg.w[name]), "detail": tm[name]})
            sig.extend(extra)
            score = max(0, min(100, sum(x["points"] for x in sig)))
            f = dict(base, kind=kind, type="netwatch-" + kind, score=score, level=cfg.level(score), signals=sig,
                     first=w[0].t if w else None, last=w[-1].t if w else None, attempts=len(w), failed=nf,
                     timing=tm, key="%s:%s" % (kind, s.addr),
                     hosts=_top([e.dst for e in w]), ports=_top([sigs.name(e.pk) if isinstance(e.pk, int) else e.pk
                                                               for e in w]))
            f["count"] = peak["count"]
            return f

        h, v, b = fast["hscan"], fast["vscan"], fast["block"]
        if b["count"] and b["hosts"] >= T["block_hosts"] and b["ports"] >= T["block_ports"]:
            found.append(mk("block", b, cfg.w["block"], T["block_hosts"] * T["block_ports"],
                            "%d host:port pairs over %d hosts and %d ports within %s"
                            % (b["count"], b["hosts"], b["ports"], _dur(T["window"])), []))
        else:
            if h["count"] >= T["hscan_hosts"]:
                found.append(mk("hscan", h, cfg.w["hscan"], T["hscan_hosts"],
                                "port %s on %d hosts within %s" % (sigs.name(h["what"]) if isinstance(h["what"], int)
                                                                    else h["what"], h["count"], _dur(T["window"])),
                                []))
            if v["count"] >= T["vscan_ports"]:
                found.append(mk("vscan", v, cfg.w["vscan"], T["vscan_ports"],
                                "%d ports on %s within %s" % (v["count"], v["what"], _dur(T["window"])), []))
        sw = fast["sweep"]
        covered = any(f["kind"] in ("hscan", "block") and any(x["name"] in ("management", "ot-ports")
                                                              for x in f["signals"]) for f in found)
        if sw["count"] >= T["sweep_hosts"] and not covered:
            found.append(mk("sweep", sw, cfg.w["sweep"], T["sweep_hosts"],
                            "management or OT ports on %d hosts within %s" % (sw["count"], _dur(T["window"])), []))
        p = fast["peers"]
        if not busy and internal and p["count"] >= T["lateral_peers"]:
            extra = []
            hist = p.get("history", [])
            if len(hist) >= 3:
                med = statistics.median(hist)
                if p["count"] >= T["lateral_ratio"] * max(med, 1):
                    extra.append({"name": "sudden", "points": int(cfg.w["sudden"]),
                                  "detail": "%d peers against a usual %.0f per %s window (%d windows seen)"
                                            % (p["count"], med, _dur(T["window"]), len(hist))})
            scans = [f for f in found if f["kind"] in ("hscan", "vscan", "block", "sweep")]
            if not scans:
                found.append(mk("lateral", p, cfg.w["lateral"], T["lateral_peers"],
                                "%d internal peers within %s" % (p["count"], _dur(T["window"])), extra))
            elif extra:                 # the scan already says "many peers"; add the jump against its history
                top = max(scans, key=lambda f: f["score"])
                top["signals"].append(extra[0])
                top["score"] = max(0, min(100, sum(x["points"] for x in top["signals"])))
                top["level"] = cfg.level(top["score"])
        sp = slow["pairs"]
        if sp["count"] >= T["slow_targets"] and not found:
            w = evs[sp["i0"]:sp["i1"] + 1]
            share = sum(1 for e in w if e.failed) / float(len(w)) if w else 0
            if share >= T["failed_ratio"]:
                found.append(mk("slow", sp, cfg.w["slow"], T["slow_targets"],
                                "%d host:port pairs within %s, under the fast thresholds"
                                % (sp["count"], _dur(T["slow_window"])), []))
        if s.ot_hits:
            ot = self._ot(s, base, szone)
            ot_hosts = {h[0] for h in ot["hosts"]}
            found = [f for f in found if not (f["kind"] == "sweep" and {h[0] for h in f["hosts"]} <= ot_hosts)]
            found.append(ot)
        for f in found:
            f["actionable"] = self._actionable(f, src, szone)
        return found, metrics

    def _ot(self, s, base, szone):
        cfg, sigs = self.cfg, self.sigs
        hits = s.ot_hits
        hosts = sorted({h[1] for h in hits})
        ports = sorted({h[2] for h in hits if h[2] is not None})
        otp = [p for p in ports if p in sigs.ot]
        zones = sorted({h[3] for h in hits})
        sig = [{"name": "ot", "points": int(cfg.w["ot"]),
                "detail": "%d attempt(s) from %s into OT zone %s (%d host(s))"
                          % (s.ot_count, ("zone " + szone.name) if szone else "outside every zone",
                             ", ".join(zones), len(hosts))}]
        if otp:
            sig.append({"name": "ot-ports", "points": int(cfg.w["ot_ports"]),
                        "detail": "OT protocol ports: %s" % ", ".join(sigs.name(p) for p in otp[:8])})
        mg = [p for p in ports if p in sigs.management]
        if mg:
            sig.append({"name": "management", "points": int(cfg.w["management"]),
                        "detail": "management ports: %s" % ", ".join(sigs.name(p) for p in mg[:8])})
        nf = sum(1 for h in hits if h[4])
        if nf and nf >= cfg.t["failed_ratio"] * len(hits):
            sig.append({"name": "failed", "points": int(cfg.w["failed"]),
                        "detail": "%d of %d denied or unanswered" % (nf, len(hits))})
        score = max(0, min(100, sum(x["points"] for x in sig)))
        return dict(base, kind="ot", type="netwatch-ot", score=score, level=cfg.level(score), signals=sig,
                    first=hits[0][0], last=hits[-1][0], attempts=s.ot_count, failed=nf, timing={},
                    key="ot:%s" % s.addr, hosts=_top([h[1] for h in hits]),
                    ports=_top([sigs.name(h[2]) if h[2] is not None else "ip" for h in hits]), count=len(hosts),
                    ot_zones=zones)

    def _actionable(self, f, src, szone):
        cfg = self.cfg
        if not cfg.respond_signal:
            return False
        if szone is not None and szone.role == "ot":
            return False                # OT is never acted on automatically
        if in_any(src, cfg.respond_never) or in_any(src, cfg.ot_gateways):
            return False
        if f["kind"] not in cfg.respond_kinds:
            return False
        rank = {"high": 0, "medium": 1, "low": 2}
        return rank[f["level"]] <= rank[cfg.respond_level]


def _top(items, n=SAMPLE):
    return [[k, c] for k, c in Counter(items).most_common(n)]


def _dur(sec):
    sec = int(sec)
    for unit, n in (("d", 86400), ("h", 3600), ("m", 60)):
        if sec >= n and sec % n == 0:
            return "%d%s" % (sec // n, unit)
    return "%ds" % sec


def _sweep(evs, window, cfg, busy, pairs_only=False):
    """Peaks over a sliding window. Each peak: count, the window (i0, i1), and details."""
    peaks = {k: {"count": 0, "i0": 0, "i1": 0, "what": None, "hosts": 0, "ports": 0}
             for k in ("hscan", "vscan", "block", "sweep", "peers", "pairs")}
    port_dsts = defaultdict(Counter)
    dst_ports = defaultdict(Counter)
    pairs = Counter()
    peers = Counter()
    mgmt = Counter()
    dq = deque()
    left = 0
    for i, e in enumerate(evs):
        dq.append(e)
        if not pairs_only:
            port_dsts[e.pk][e.dst] += 1
            dst_ports[e.dst][e.pk] += 1
            if e.internal and not busy:
                peers[e.dst] += 1
            if e.mgmt or e.ot:
                mgmt[e.dst] += 1
        pairs[(e.dst, e.pk)] += 1
        while dq and dq[0].t < e.t - window:
            o = dq.popleft()
            left += 1
            _dec(pairs, (o.dst, o.pk))
            if not pairs_only:
                _dec(port_dsts[o.pk], o.dst)
                if not port_dsts[o.pk]:
                    del port_dsts[o.pk]
                _dec(dst_ports[o.dst], o.pk)
                if not dst_ports[o.dst]:
                    del dst_ports[o.dst]
                if o.internal and not busy:
                    _dec(peers, o.dst)
                if o.mgmt or o.ot:
                    _dec(mgmt, o.dst)
        _peak(peaks["pairs"], len(pairs), left, i)
        if pairs_only:
            continue
        _peak(peaks["hscan"], len(port_dsts[e.pk]), left, i, e.pk)
        _peak(peaks["vscan"], len(dst_ports[e.dst]), left, i, e.dst)
        nh, np_ = len(dst_ports), len(port_dsts)
        if nh >= cfg.t["block_hosts"] and np_ >= cfg.t["block_ports"] and len(pairs) >= 2 * nh:
            if _peak(peaks["block"], len(pairs), left, i):
                peaks["block"]["hosts"], peaks["block"]["ports"] = nh, np_
        _peak(peaks["sweep"], len(mgmt), left, i)
        _peak(peaks["peers"], len(peers), left, i)
    if not pairs_only:
        peaks["peers"]["history"] = _peer_history(evs, window, busy)
    return peaks


def _dec(c, k):
    n = c.get(k, 0) - 1
    if n <= 0:
        c.pop(k, None)
    else:
        c[k] = n


def _peak(p, count, i0, i1, what=None):
    if count > p["count"]:
        p["count"], p["i0"], p["i1"], p["what"] = count, i0, i1, what
        return True
    return False


def _peer_history(evs, window, busy):
    """Distinct internal peers per fixed window, for the windows with any internal traffic."""
    if busy:
        return []
    buckets = defaultdict(set)
    for e in evs:
        if e.internal:
            buckets[int(e.t // window)].add(e.dst)
    counts = [len(v) for _k, v in sorted(buckets.items())]
    if len(counts) <= 1:
        return []
    peak = max(counts)
    rest = list(counts)
    rest.remove(peak)
    return rest[:500]


def timing(window_evs, T, integer_times, aggregated):
    """Timing verdict over the first contact with each new target in the window."""
    if aggregated:
        return {"note": "aggregated flow records: timing not judged"}
    seen, ts = set(), []
    for e in window_evs:
        k = (e.dst, e.pk)
        if k not in seen:
            seen.add(k)
            ts.append(e.t)
    gaps = [b - a for a, b in zip(ts, ts[1:])]
    out = {"targets": len(ts), "gaps": len(gaps)}
    if len(gaps) < T["min_gaps"]:
        out["note"] = "too few gaps to judge timing"
        return out
    span = ts[-1] - ts[0]
    med = statistics.median(gaps)
    out["median_gap"] = round(med, 3)
    out["rate"] = round(len(ts) / span, 2) if span > 0 else None
    if integer_times:
        out["resolution"] = "1s"
        if span > 0 and len(ts) / span >= 1.0 / T["fast_gap"]:
            out["fast"] = "%d new targets in %.0fs (%.1f per second)" % (len(ts), span, len(ts) / span)
        elif span == 0 and len(ts) >= 1.0 / T["fast_gap"]:
            out["fast"] = "%d new targets within one second" % len(ts)
    elif med <= T["fast_gap"]:
        out["fast"] = "median %.3fs between new targets (%d targets)" % (med, len(ts))
    pos = [g for g in gaps if g > 0]
    if len(pos) >= T["min_gaps"]:
        mean = statistics.mean(pos)
        cv = statistics.pstdev(pos) / mean if mean > 0 else 0
        out["cv"] = round(cv, 3)
        floor = 2.0 if integer_times else 0.05
        if cv <= T["regular_cv"] and statistics.median(pos) >= floor:
            out["regular"] = "gaps of %.2fs with variation %.2f: a timer, not a person" % (statistics.median(pos), cv)
    pauses = [g for g in gaps if T["think_min"] <= g <= T["think_max"]]
    inside = [g for g in gaps if g <= T["burst_gap"]]
    bursts, run = 0, 0
    for g in gaps:
        if g <= T["burst_gap"]:
            run += 1
        else:
            if run >= 2:
                bursts += 1
            run = 0
    if run >= 2:
        bursts += 1
    if bursts >= T["min_bursts"] and len(pauses) >= T["min_bursts"] - 1 and len(inside) >= 0.5 * len(gaps) and \
            not out.get("regular"):
        out["paced"] = "%d bursts at machine speed separated by %d pauses of %.0f-%.0fs (median %.1fs): " \
                       "the pace of an agent choosing its next step" % (
                           bursts, len(pauses), min(pauses), max(pauses), statistics.median(pauses))
    return out
