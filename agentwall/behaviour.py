# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Behaviour score (0-100) for clients that are not a verified bot."""

import configparser
import ipaddress
import math
import os
import re
from collections import Counter, defaultdict

from .signatures import DATA_DIR

DEFAULT_BEHAVIOUR = os.path.join(DATA_DIR, "behaviour.ini")

_NUM_RE = re.compile(r"\d+")
_CHROME_RE = re.compile(r"\b(?:Chrome|CriOS)/(\d+)\.")
_FIREFOX_RE = re.compile(r"\bFirefox/(\d+)\.")
NON_CONTENT = ("/robots.txt", "/sitemap.xml", "/favicon.ico", "/ads.txt", "/llms.txt")


# Paths that only answer 2xx/304 to a client with valid credentials (a
# WordPress session cookie, an application password or WooCommerce API keys).
# A success there proves a login, which a scraper does not have.
DEFAULT_AUTH = (
    r"^/wp-admin(/|$)",
    # Only routes that need API keys or a session: not the namespace index,
    # not orders/statuses, not products, which can be public.
    r"^/wp-json/wc/v\d+/orders(/\d+(/(notes|refunds)(/\d+)?)?)?/?(\?|$)",
    r"^/wp-json/wc/v\d+/(system_status|reports|settings|payment_gateways|customers|coupons|taxes|webhooks)(/|\?|$)",
    r"^/wp-json/wc-analytics/",
    r"^/wp-json/wp/v2/users/me\b",
    r"^/\?rest_route=/wp/v2/users/me\b",
)
# ... except these, which answer anybody.
DEFAULT_AUTH_EXCLUDE = (
    r"^/wp-admin/(admin-ajax|admin-post|install|setup-config|upgrade|load-styles|load-scripts|async-upload)\.php",
    r"^/wp-admin/(css|js|images|maint|includes)/",
)


class Config:
    def __init__(self, weights, thresholds, bait, assets, auth=None, auth_exclude=None):
        self.w = weights
        self.t = thresholds
        self.bait = bait
        self.assets = assets
        self.auth = auth if auth is not None else [re.compile(p, re.IGNORECASE) for p in DEFAULT_AUTH]
        self.auth_exclude = auth_exclude if auth_exclude is not None else \
            [re.compile(p, re.IGNORECASE) for p in DEFAULT_AUTH_EXCLUDE]

    @property
    def auth_window(self):
        """Seconds an authenticated request covers before and after it."""
        return self.t.get("auth_window_hours", 24) * 3600.0

    @property
    def high_score(self):
        return self.t["high_score"]


def load_config(path=None):
    path = path or DEFAULT_BEHAVIOUR
    cp = configparser.ConfigParser(interpolation=None)
    with open(path, encoding="utf-8") as f:
        cp.read_file(f)
    weights = {k: float(v) for k, v in cp["weights"].items()} if cp.has_section("weights") else {}
    thresholds = {k: float(v) for k, v in cp["thresholds"].items()} if cp.has_section("thresholds") else {}
    def patterns(section, key, what):
        out = []
        for line in cp.get(section, key, fallback="").splitlines():
            line = line.strip()
            if line:
                try:
                    out.append(re.compile(line, re.IGNORECASE))
                except re.error as e:
                    raise ValueError("%s: bad %s pattern %r: %s" % (path, what, line, e))
        return out

    bait = patterns("bait", "patterns", "bait")
    auth = auth_exclude = None
    if cp.has_option("authenticated", "patterns"):
        auth = patterns("authenticated", "patterns", "authenticated")
    if cp.has_option("authenticated", "exclude"):
        auth_exclude = patterns("authenticated", "exclude", "authenticated exclude")
    assets = set(cp.get("assets", "extensions", fallback="").lower().split())
    missing = [k for k in ("high_score", "min_requests", "min_pages") if k not in thresholds]
    if missing:
        raise ValueError("%s: [thresholds] is missing %s" % (path, ", ".join(missing)))
    return Config(weights, thresholds, bait, assets, auth, auth_exclude)


def network_key(ip_s):
    """The /24 (IPv4) or /48 (IPv6) a client belongs to, or None."""
    try:
        ip = ipaddress.ip_address(ip_s)
    except ValueError:
        return None
    prefix = 24 if ip.version == 4 else 48
    return str(ipaddress.ip_network("%s/%d" % (ip, prefix), strict=False))


def _ramp(x, lo, hi):
    if hi <= lo:
        return 1.0 if x >= hi else 0.0
    return max(0.0, min(1.0, (x - lo) / (hi - lo)))


def _bare_path(path):
    return path.split("?", 1)[0].split("#", 1)[0]


def is_asset(path, cfg):
    p = _bare_path(path).rsplit("/", 1)[-1]
    if "." not in p:
        return False
    return p.rsplit(".", 1)[-1].lower() in cfg.assets


def _longest_run(values):
    best, run, prev = 0, 0, None
    for v in sorted(values):
        run = run + 1 if prev is not None and v == prev + 1 else 1
        best = max(best, run)
        prev = v
    return best


def _sequential(pages):
    """Longest run of consecutive numbers in the same URL position."""
    buckets = defaultdict(set)
    for path in pages:
        nums = _NUM_RE.findall(path)
        if not nums or len(nums) > 4:
            continue
        template = _NUM_RE.sub("N", path)
        for i, n in enumerate(nums):
            if len(n) <= 9:
                buckets[(template, i)].add(int(n))
    best, where = 0, None
    for (template, i), vals in buckets.items():
        run = _longest_run(vals)
        if run > best:
            best, where = run, (template, min(vals), max(vals))
    return best, where


def _outdated(ua, cfg):
    m = _CHROME_RE.search(ua)
    if m and int(m.group(1)) < cfg.t.get("chrome_min", 0):
        return "Chrome %s" % m.group(1)
    m = _FIREFOX_RE.search(ua)
    if m and int(m.group(1)) < cfg.t.get("firefox_min", 0):
        return "Firefox %s" % m.group(1)
    return None


class Score:
    def __init__(self, score, reasons, features, scored=True):
        self.score = score
        self.reasons = reasons     # list of dicts: signal, points, detail
        self.features = features
        self.scored = scored

    def as_dict(self):
        return {"score": self.score, "scored": self.scored, "reasons": self.reasons,
                "features": self.features}

    def reason_text(self, limit=None):
        items = self.reasons[:limit] if limit else self.reasons
        return "; ".join(r["detail"] for r in items)


def bait_match(path, cfg):
    return any(p.search(path) for p in cfg.bait)


def auth_proof(rec, cfg):
    """True when the request succeeded on a path that needs credentials.

    The address changes nothing here: a shop whose public IP is dynamic is
    recognised again by its first authenticated request from the new one.
    """
    if not (200 <= rec.status < 300 or rec.status == 304):
        return False
    path = rec.path
    if not any(p.search(path) for p in cfg.auth):
        return False
    return not any(p.search(path) for p in cfg.auth_exclude)


def is_bait(rec, cfg):
    """A bait hit: a bait path that was not answered as an authenticated request
    (a logged-in app reading /wp-json/wp/v2/users/me is not probing)."""
    return bait_match(rec.path, cfg) and not auth_proof(rec, cfg)


def auth_coverage(records, cfg):
    """[bool] per record (same order): within auth_window of an authenticated
    request from the same client. Pass the records of one client."""
    proofs = sorted(r.ts.timestamp() for r in records if auth_proof(r, cfg))
    if not proofs:
        return [False] * len(records)
    from bisect import bisect_left
    win = cfg.auth_window
    out = []
    for r in records:
        t = r.ts.timestamp()
        i = bisect_left(proofs, t - win)
        out.append(i < len(proofs) and proofs[i] <= t + win)
    return out


def stats_of(records, cfg):
    """The raw counts behind a score, from a list of Records (any order).

    The streaming engine of 'respond' keeps the same counts incrementally
    over a sliding window and scores them with score_stats(), so a live
    score and a detect score of the same requests agree.
    """
    recs = sorted(records, key=lambda r: r.ts)
    n = len(recs)
    st = {"n": n}
    if not n:
        return st
    epochs = [r.ts.timestamp() for r in recs]
    per_minute = Counter(int(e // 60) for e in epochs)
    st["peak"] = max(per_minute.values())
    burst, j = 0, 0
    for i in range(n):
        while epochs[i] - epochs[j] >= 10:
            j += 1
        burst = max(burst, i - j + 1)
    st["burst"] = burst
    pages = [r for r in recs if not is_asset(r.path, cfg)]
    st["pages"] = len(pages)
    st["assets"] = n - len(pages)
    page_paths = [r.path for r in pages]
    st["seq_run"], st["seq_where"] = _sequential(page_paths)
    st["distinct_pages"] = len(set(page_paths))
    deep = [r for r in pages if _bare_path(r.path) not in NON_CONTENT and r.path != "/"]
    st["deep"] = len(deep)
    st["deep_noref"] = sum(1 for r in deep if not r.referer)
    st["empty_ua"] = sum(1 for r in recs if not r.ua)
    st["outdated"] = Counter(o for o in (_outdated(r.ua, cfg) for r in recs if r.ua) if o)
    st["uas"] = len(set(r.ua for r in recs))
    st["errors"] = sum(1 for r in recs if 400 <= r.status < 500)
    st["bait"] = list(dict.fromkeys(r.path for r in recs if is_bait(r, cfg)))
    st["bait_hits"] = sum(1 for r in recs if is_bait(r, cfg))
    gaps = [b - a for a, b in zip(epochs, epochs[1:])]
    st["gaps"] = len(gaps)
    st["gap_sum"] = sum(gaps)
    mean = st["gap_sum"] / len(gaps) if gaps else 0.0
    st["gap_sq"] = sum((g - mean) ** 2 for g in gaps)  # centred sum of squares
    st["night"] = sum(1 for r in recs if r.ts.hour < 6)
    return st


def score_client(records, cfg, group=False):
    """Score a list of Records from one client (or one network when group=True)."""
    return score_stats(stats_of(records, cfg), cfg, group)


def score_stats(st, cfg, group=False):
    """Score from the counts of stats_of() (or the incremental equivalent)."""
    t, w = cfg.t, cfg.w
    n = st["n"]
    features = {"requests": n}
    if n < t["min_requests"]:
        return Score(0, [], features, scored=False)

    signals = []

    def add(name, strength, detail):
        points = w.get(name, 0.0) * strength
        if points > 0:
            signals.append({"signal": name, "points": round(points, 1), "detail": detail})

    # Rate and burstiness
    peak = st["peak"]
    features["peak_per_minute"] = peak
    add("rate", _ramp(peak, t.get("rate_low", 20), t.get("rate_high", 120)),
        "%d requests in one minute" % peak)
    burst = st["burst"]
    features["peak_per_10s"] = burst
    add("burst", _ramp(burst, t.get("burst_low", 5), t.get("burst_high", 25)),
        "%d requests within 10 seconds" % burst)

    # Pages versus assets
    pages, assets = st["pages"], st["assets"]
    share = assets / float(n)
    features["pages"] = pages
    features["asset_share"] = round(share, 3)
    min_pages = t["min_pages"]
    if pages >= min_pages:
        limit = t.get("asset_share", 0.05)
        if share < limit:
            add("no_assets", 1.0 - share / limit,
                "%d pages and %d CSS/JS/image requests" % (pages, assets))

    run, where = st["seq_run"], st["seq_where"]
    features["sequential_run"] = run
    if where:
        add("sequential", _ramp(run, t.get("sequential_min_run", 5) - 1, t.get("sequential_full_run", 20)),
            "walked %s from %d to %d (%d in a row)" % (where[0], where[1], where[2], run))

    if pages >= t.get("distinct_min_pages", 30):
        ratio = st["distinct_pages"] / float(pages)
        features["distinct_ratio"] = round(ratio, 3)
        add("distinct_paths", _ramp(ratio, t.get("distinct_ratio_low", 0.85), t.get("distinct_ratio_high", 0.98)),
            "%.0f%% of pages requested only once" % (ratio * 100))

    if st["deep"] >= min_pages:
        ref_share = st["deep_noref"] / float(st["deep"])
        features["no_referer_share"] = round(ref_share, 3)
        add("no_referer", _ramp(ref_share, t.get("no_referer_low", 0.5), 1.0),
            "%.0f%% of inner pages without Referer" % (ref_share * 100))

    # User-Agent
    empty_ua = st["empty_ua"] / float(n)
    old = st["outdated"]
    old_share = sum(old.values()) / float(n)
    if empty_ua >= 0.5:
        add("ua_anomaly", empty_ua, "empty User-Agent on %.0f%% of requests" % (empty_ua * 100))
    elif old_share >= 0.5:
        add("ua_anomaly", 0.7 * old_share, "outdated browser in User-Agent (%s)" % old.most_common(1)[0][0])
    uas = st["uas"]
    features["user_agents"] = uas
    if not group:
        add("ua_rotation", _ramp(uas, t.get("ua_rotation_low", 2), t.get("ua_rotation_high", 8)),
            "%d different User-Agents" % uas)

    # Errors
    if n >= 10:
        err = st["errors"] / float(n)
        features["error_share"] = round(err, 3)
        add("errors", _ramp(err, t.get("error_low", 0.2), t.get("error_high", 0.6)),
            "%.0f%% of answers were 4xx" % (err * 100))

    # Bait paths
    features["bait_hits"] = st["bait_hits"]
    uniq = st["bait"]
    if uniq:
        more = " (+%d more)" % (len(uniq) - 3) if len(uniq) > 3 else ""
        add("bait", 1.0, "requested bait paths: %s%s" % (", ".join(uniq[:3]), more))

    # Pacing
    if not group and n >= 11 and st["gaps"]:
        mean = st["gap_sum"] / st["gaps"]
        if mean >= t.get("pacing_min_interval", 2):
            sd = math.sqrt(max(0.0, st["gap_sq"]) / st["gaps"])
            cv = sd / mean
            features["pacing_cv"] = round(cv, 3)
            strength = 1.0 - _ramp(cv, t.get("pacing_cv_low", 0.1), t.get("pacing_cv_high", 0.5))
            add("pacing", strength, "one request every %.0fs (+/- %.0fs)" % (mean, sd))
            night = st["night"] / float(n)
            features["night_share"] = round(night, 3)
            if strength > 0 and night >= t.get("night_share", 0.8):
                add("night", strength, "%.0f%% of requests between 00:00 and 06:00" % (night * 100))

    signals.sort(key=lambda s: -s["points"])
    total = int(round(min(100.0, sum(s["points"] for s in signals))))
    return Score(total, signals, features)
