# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Analysis of parsed records and the terminal, JSON and CSV reports."""

import csv
import json
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

from . import __version__
from .behaviour import Score, auth_coverage, is_bait, network_key, score_client, _bare_path
from .verify import VERIFIED, SPOOFED, UNVERIFIABLE, NOT_A_BOT, is_internal, parse_ip

CATEGORIES = [
    ("human", "human-likely"),
    ("verified-search", "verified search engine"),
    ("verified-ai", "verified AI crawler"),
    ("unverified-ai", "unverified AI UA"),
    ("unverified-bot", "unverified bot UA"),
    ("spoofed", "spoofed bot"),
    ("scripted", "scripting library"),
    ("automation", "high-score automation"),
]
LABELS = dict(CATEGORIES)
AI_CATS = ("verified-ai", "unverified-ai", "spoofed")
SPARK = " .:-=+*#"


# --- Colors ---
class C:
    RED = "\033[0;31m"
    GREEN = "\033[0;32m"
    YELLOW = "\033[1;33m"
    CYAN = "\033[0;36m"
    MAGENTA = "\033[0;35m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    NC = "\033[0m"

    @staticmethod
    def disable():
        for attr in ["RED", "GREEN", "YELLOW", "CYAN", "MAGENTA", "BOLD", "DIM", "NC"]:
            setattr(C, attr, "")


def _iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if dt else None


def human_bytes(n):
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or unit == "TB":
            return ("%d %s" % (n, unit)) if unit == "B" else ("%.1f %s" % (n, unit))
        n /= 1024.0
    return str(n)


class Classification:
    """Per-request results of phase 1, shared by the report and the policy simulator.

    matched[i]  (Record, Signature or None)
    statuses[i] verification status of request i
    cats[i]     report category of request i (see CATEGORIES)
    ver         {(ip, signature name): (status, detail)}
    ip_scores   {ip: behaviour.Score} for every client that is not a verified bot
    net_scores  {network: behaviour.Score} for groups of unlabelled clients
    flagged_nets networks whose group score reached the threshold
    covered[i]  request i is within the auth window of an authenticated request
    auth        {ip: Score} of the covered requests of each authenticated client
    """

    def __init__(self, matched, statuses, cats, ver, ip_scores, net_scores, net_ips, by_net,
                 flagged_nets, threshold, covered=None, auth=None):
        self.matched = matched
        self.statuses = statuses
        self.cats = cats
        self.ver = ver
        self.ip_scores = ip_scores
        self.net_scores = net_scores
        self.net_ips = net_ips
        self.by_net = by_net
        self.flagged_nets = flagged_nets
        self.threshold = threshold
        self.covered = covered if covered is not None else [False] * len(matched)
        self.auth = auth or {}


def add_signals(sc, signals):
    """A Score with extra signals (trap and canary events) added, capped at 100."""
    reasons = sorted(sc.reasons + list(signals), key=lambda r: -r["points"])
    total = int(round(min(100.0, sum(r["points"] for r in reasons))))
    feats = dict(sc.features)
    feats["trap_signals"] = [r["signal"] for r in signals]
    return Score(total, reasons, feats, scored=True)


def _internal(ip_s):
    ip = parse_ip(ip_s)
    return ip is not None and is_internal(ip)


# Requests a host makes to itself: WordPress cron called over loopback and
# Apache waking its own children. Internal, but they hide no visitor.
SELF_PATHS = ("/wp-cron.php",)
SELF_UAS = ("internal dummy connection",)
BLIND_SHARE = 0.10


def internal_summary(records):
    """How much of the traffic comes from internal addresses, and how much of it hides visitors.

    Returns None when no request is internal, else a dict with the shares
    (of all requests) and the top internal addresses.
    """
    n = Counter()
    own = 0
    for r in records:
        if not _internal(r.ip):
            continue
        n[r.ip] += 1
        if _bare_path(r.path) in SELF_PATHS or any(u in (r.ua or "").lower() for u in SELF_UAS):
            own += 1
    total = len(records)
    if not total or not n:
        return None
    internal = sum(n.values())
    return {"requests": internal, "share": round(internal / float(total), 4),
            "self_requests": own, "hidden_share": round((internal - own) / float(total), 4),
            "top": [{"ip": ip, "requests": c} for ip, c in n.most_common(3)]}


def internal_warning(records, blind_share=BLIND_SHARE):
    """A warning when a large share of the traffic comes from internal addresses."""
    info = internal_summary(records)
    if info is None or info["share"] < 0.01:
        return None
    top = ", ".join("%s (%d)" % (e["ip"], e["requests"]) for e in info["top"])
    own = ""
    if info["self_requests"]:
        own = "; %d of them are the host calling itself (wp-cron, Apache dummy connections)" % info["self_requests"]
    msg = ("%.1f%% of requests come from internal addresses (%s)%s: a reverse proxy, NAT or Docker's "
           "userland proxy hides the real clients (often every IPv6 visitor). They are not scored or "
           "verified; log the real client address to analyse them (docs/real-client-ip.md)"
           % (info["share"] * 100, top, own))
    if info["hidden_share"] >= blind_share:
        msg = ("BLIND: %.1f%% of requests hide their real client, so this report misses part of the "
               "traffic and every ban decision on it is unreliable. " % (info["hidden_share"] * 100)) + msg
    return msg


def forge_claims(matched, ver, bcfg):
    """Mark as spoofed a named crawler that asks for a bait path.

    Crawlers follow links and nothing links to /.env or a wp-config backup, so
    an address that claims a known bot and asks for one is forging the name,
    whatever its range says, unless it is inside the operator's published
    ranges (then it stays verified). Changes ver in place.
    """
    bait, robots = {}, set()
    for r, s in matched:
        if s is None or s.is_library or s.generic:
            continue
        key = (r.ip, s.name)
        if _bare_path(r.path) == "/robots.txt":
            robots.add(key)
        elif key not in bait and is_bait(r, bcfg):
            bait[key] = r.path
    for key, path in bait.items():
        st, detail = ver[key]
        if st == VERIFIED:
            continue
        ver[key] = (SPOOFED, "claims %s but requested bait path %s%s (%s)"
                    % (key[1], path[:80], "" if key in robots else ", never asked for robots.txt", detail))


def classify(records, matcher, verifier, bcfg, threshold=None, extra_signals=None):
    """Match, verify and score every request. Returns a Classification.

    extra_signals: {ip: [signal dicts]} from trap and canary events, added to
    the behaviour score of clients that also appear in the logs.
    """
    thr = bcfg.high_score if threshold is None else threshold
    matched = [(r, matcher.match(r.ua)) for r in records]
    pairs = {(r.ip, s) for r, s in matched if s is not None and not s.is_library}
    ver = verifier.verify(pairs)
    forge_claims(matched, ver, bcfg)

    def status_of(r, s):
        if s is None or s.is_library:
            return NOT_A_BOT
        return ver[(r.ip, s.name)][0]

    statuses = [status_of(r, s) for r, s in matched]

    # Authenticated clients: requests near a login-only success are left out
    # of the behaviour score (and of network groups), whatever the address.
    per_ip = defaultdict(list)
    for i, (r, s) in enumerate(matched):
        if statuses[i] != VERIFIED and not _internal(r.ip):
            per_ip[r.ip].append(i)
    covered = [False] * len(matched)
    for ip, idx in per_ip.items():
        for i, c in zip(idx, auth_coverage([matched[i][0] for i in idx], bcfg)):
            covered[i] = c

    # Behaviour: everything that is not a verified bot
    by_ip, by_net, net_ips = defaultdict(list), defaultdict(list), defaultdict(set)
    auth_recs = defaultdict(list)
    for (r, s), st, cov in zip(matched, statuses, covered):
        if st == VERIFIED:
            continue
        if cov:
            auth_recs[r.ip].append(r)
        else:
            by_ip[r.ip].append(r)
    # An internal address in a public log is a proxy or container gateway
    # standing in for many visitors: its mixed traffic says nothing about any
    # one of them, and banning it would ban them all. Not scored; warned about.
    ip_scores = {ip: (Score(0, [], {"requests": len(rs), "internal": True}, scored=False)
                      if _internal(ip) else score_client(rs, bcfg))
                 for ip, rs in by_ip.items()}
    auth = {ip: score_client(rs, bcfg) for ip, rs in auth_recs.items()}
    for ip, sigs in (extra_signals or {}).items():
        if ip in ip_scores and sigs:
            ip_scores[ip] = add_signals(ip_scores[ip], sigs)
    # Networks catch scrapers spread over many addresses: group only the
    # unlabelled clients that do not already score high on their own.
    for (r, s), st, cov in zip(matched, statuses, covered):
        if st == NOT_A_BOT and not cov and ip_scores[r.ip].score < thr:
            net = network_key(r.ip)
            if net:
                by_net[net].append(r)
                net_ips[net].add(r.ip)
    net_scores = {}
    min_ips = bcfg.t.get("group_min_ips", 3)
    for net, rs in by_net.items():
        if len(net_ips[net]) >= min_ips:
            net_scores[net] = score_client(rs, bcfg, group=True)
    flagged_nets = {n for n, sc in net_scores.items() if sc.score >= thr}

    # Categories
    cats = []
    for (r, s), st, cov in zip(matched, statuses, covered):
        if cov and st != SPOOFED:
            c = "human"
        elif s is not None and not s.is_library:
            if st == VERIFIED:
                c = "verified-ai" if s.ai else "verified-search"
            elif st == SPOOFED:
                c = "spoofed"
            else:
                c = "unverified-ai" if s.ai else "unverified-bot"
        else:
            sc = ip_scores.get(r.ip)
            if (sc and sc.score >= thr) or network_key(r.ip) in flagged_nets:
                c = "automation"
            elif s is not None:
                c = "scripted"
            else:
                c = "human"
        cats.append(c)
    return Classification(matched, statuses, cats, ver, ip_scores, net_scores, net_ips, by_net,
                          flagged_nets, thr, covered, auth)


def analyse(records, stats, matcher, verifier, bcfg, top=10, threshold=None, extra_signals=None):
    """Classify every request and build the report data (a JSON-friendly dict)."""
    cl = classify(records, matcher, verifier, bcfg, threshold, extra_signals)
    thr = cl.threshold
    matched, statuses, cats, ver = cl.matched, cl.statuses, cl.cats, cl.ver
    ip_scores, net_scores, net_ips = cl.ip_scores, cl.net_scores, cl.net_ips
    by_net, flagged_nets = cl.by_net, cl.flagged_nets

    total = len(records)
    total_bytes = sum(r.size for r in records)
    summary = {k: {"label": LABELS[k], "requests": 0, "bytes": 0, "clients": set()} for k, _ in CATEGORIES}
    for r, c in zip(records, cats):
        e = summary[c]
        e["requests"] += 1
        e["bytes"] += r.size
        e["clients"].add(r.ip)
    for e in summary.values():
        e["clients"] = len(e["clients"])
        e["share"] = round(e["requests"] / float(total), 4) if total else 0.0

    # Operators
    ops = {}
    for (r, s), st in zip(matched, statuses):
        if s is None or s.is_library:
            continue
        o = ops.setdefault(s.operator, {"operator": s.operator, "requests": 0, "bytes": 0,
                                        "bots": Counter(), VERIFIED: 0, SPOOFED: 0, UNVERIFIABLE: 0,
                                        "clients": set()})
        o["requests"] += 1
        o["bytes"] += r.size
        o["bots"][s.name] += 1
        o[st] += 1
        o["clients"].add(r.ip)
    operators = sorted(ops.values(), key=lambda o: (-o["requests"], o["operator"]))
    for o in operators:
        o["bots"] = dict(o["bots"].most_common())
        o["clients"] = len(o["clients"])

    # Spoofers
    spoof = {}
    for (r, s), st in zip(matched, statuses):
        if st != SPOOFED:
            continue
        key = (r.ip, s.name)
        e = spoof.get(key)
        if e is None:
            e = spoof[key] = {"ip": r.ip, "claims": s.name, "operator": s.operator, "requests": 0,
                              "bytes": 0, "first": r.ts, "last": r.ts, "detail": ver[key][1]}
        e["requests"] += 1
        e["bytes"] += r.size
        e["first"] = min(e["first"], r.ts)
        e["last"] = max(e["last"], r.ts)
    spoofers = sorted(spoof.values(), key=lambda e: -e["requests"])

    # Clients
    clients = {}
    for (r, s), st, c in zip(matched, statuses, cats):
        e = clients.get(r.ip)
        if e is None:
            e = clients[r.ip] = {"ip": r.ip, "network": network_key(r.ip), "requests": 0, "bytes": 0,
                                 "categories": Counter(), "bots": Counter(), "verification": {},
                                 "first": r.ts, "last": r.ts}
        e["requests"] += 1
        e["bytes"] += r.size
        e["categories"][c] += 1
        if s is not None:
            e["bots"][s.name] += 1
            if not s.is_library:
                e["verification"][s.name] = {"status": st, "detail": ver[(r.ip, s.name)][1]}
        e["first"] = min(e["first"], r.ts)
        e["last"] = max(e["last"], r.ts)
    for ip, e in clients.items():
        sc = ip_scores.get(ip)
        e["category"] = e["categories"].most_common(1)[0][0]
        e["categories"] = dict(e["categories"])
        e["bots"] = dict(e["bots"])
        e["score"] = sc.score if sc else None
        e["reasons"] = sc.reasons if sc else []
        e["features"] = sc.features if sc else {}
        if e["network"] in flagged_nets and (sc is None or sc.score < thr):
            e["flagged_by_network"] = e["network"]

    covered_n = Counter(r.ip for (r, s), cov in zip(matched, cl.covered) if cov)
    for ip, e in clients.items():
        if covered_n.get(ip):
            e["authenticated_requests"] = covered_n[ip]
    high = [e for e in clients.values() if e["score"] is not None and e["score"] >= thr]
    high.sort(key=lambda e: (-e["score"], -e["requests"]))
    # Clients with credentials whose authenticated traffic itself looks
    # automated: a POS or sync job, or stolen credentials. Never flagged, but
    # worth a look.
    authenticated = []
    for ip, sc in cl.auth.items():
        authenticated.append({"ip": ip, "network": network_key(ip), "requests": covered_n.get(ip, 0),
                              "score": sc.score if sc.scored else None, "reasons": sc.reasons,
                              "unauthenticated_requests": clients[ip]["requests"] - covered_n.get(ip, 0)})
    authenticated.sort(key=lambda e: (-(e["score"] or 0), -e["requests"]))
    networks = []
    for net in flagged_nets:
        sc = net_scores[net]
        members = net_ips[net]
        below = sum(1 for ip in members if ip_scores[ip].score < thr)
        networks.append({"network": net, "addresses": len(members), "addresses_below_threshold": below,
                         "requests": len(by_net[net]), "bytes": sum(r.size for r in by_net[net]),
                         "score": sc.score, "reasons": sc.reasons})
    networks.sort(key=lambda e: (-e["score"], -e["requests"]))

    # Paths hit by AI bots
    paths, path_bots = Counter(), defaultdict(Counter)
    for (r, s), c in zip(matched, cats):
        if s is not None and s.ai and c in AI_CATS:
            p = _bare_path(r.path) or "-"
            paths[p] += 1
            path_bots[p][s.name] += 1
    ai_paths = [{"path": p, "requests": n, "bots": dict(path_bots[p].most_common())}
                for p, n in paths.most_common(top)]

    timeline = _timeline(records, cats)
    times = [r.ts for r in records]
    return {
        "tool": "agentwall", "version": __version__,
        "generated": _iso(datetime.now(timezone.utc)),
        "input": stats.as_dict(),
        "period": {"start": _iso(min(times)) if times else None, "end": _iso(max(times)) if times else None},
        "threshold": thr,
        "warnings": list(verifier.warnings) + [w for w in [internal_warning(records)] if w],
        "internal": internal_summary(records),
        "summary": {"requests": total, "bytes": total_bytes, "clients": len(clients),
                    "categories": summary},
        "operators": operators,
        "spoofers": spoofers,
        "high_score_clients": high,
        "high_score_networks": networks,
        "authenticated_clients": authenticated,
        "ai_paths": ai_paths,
        "timeline": timeline,
        "clients": sorted(clients.values(), key=lambda e: -e["requests"]),
    }


def _timeline(records, cats):
    rows = {"all": Counter(), "human": Counter(), "ai": Counter(), "automation": Counter()}
    for r, c in zip(records, cats):
        h = r.ts.astimezone(timezone.utc).replace(minute=0, second=0, microsecond=0)
        rows["all"][h] += 1
        if c == "human":
            rows["human"][h] += 1
        elif c in AI_CATS:
            rows["ai"][h] += 1
        elif c in ("automation", "scripted"):
            rows["automation"][h] += 1
    if not rows["all"]:
        return {"start": None, "hours": 0, "bucket_hours": 1, "series": {}}
    start, end = min(rows["all"]), max(rows["all"])
    hours = int((end - start).total_seconds() // 3600) + 1
    bucket = max(1, -(-hours // 72))
    n = -(-hours // bucket)
    series = {}
    for name, cnt in rows.items():
        vals = [0] * n
        for h, v in cnt.items():
            vals[int((h - start).total_seconds() // 3600) // bucket] += v
        series[name] = vals
    return {"start": _iso(start), "hours": hours, "bucket_hours": bucket, "series": series}


def sparkline(values, scale_max=None):
    m = scale_max if scale_max else max(values or [0])
    if not m:
        return " " * len(values)
    out = []
    for v in values:
        if v <= 0:
            out.append(" ")
        else:
            out.append(SPARK[max(1, min(len(SPARK) - 1, int(round(v / float(m) * (len(SPARK) - 1)))))])
    return "".join(out)


# --- Rendering ---

def _jsonable(o):
    if isinstance(o, datetime):
        return _iso(o)
    if isinstance(o, set):
        return sorted(o)
    if isinstance(o, Counter):
        return dict(o)
    raise TypeError(repr(o))


def render_json(result, out):
    json.dump(result, out, indent=2, default=_jsonable)
    out.write("\n")


CSV_FIELDS = ["ip", "network", "category", "requests", "bytes", "bots", "verification",
              "score", "reasons", "first", "last"]


def render_csv(result, out):
    w = csv.writer(out, lineterminator="\n")
    w.writerow(CSV_FIELDS)
    for e in result["clients"]:
        w.writerow([
            e["ip"], e["network"] or "", e["category"], e["requests"], e["bytes"],
            " ".join("%s:%d" % kv for kv in e["bots"].items()),
            " ".join("%s:%s" % (k, v["status"]) for k, v in e["verification"].items()),
            "" if e["score"] is None else e["score"],
            "; ".join(r["detail"] for r in e["reasons"]),
            _iso(e["first"]), _iso(e["last"]),
        ])


def _cut(s, n):
    s = str(s)
    return s if len(s) <= n else s[:n - 3] + "..."


def _table(out, headers, rows, aligns=None, indent="  "):
    aligns = aligns or ["<"] * len(headers)
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(str(cell)))

    def line(cells, color=""):
        parts = []
        for i, cell in enumerate(cells):
            parts.append(("{:%s%d}" % (aligns[i], widths[i])).format(str(cell)))
        return indent + color + "  ".join(parts).rstrip() + (C.NC if color else "")

    out.write(line(headers, C.DIM) + "\n")
    for row in rows:
        out.write(line(row) + "\n")


def _section(out, title):
    out.write("\n%s%s%s\n" % (C.BOLD + C.CYAN, title, C.NC))


def _pct(x):
    return "%5.1f%%" % (x * 100)


def render_terminal(result, out, top=10):
    s = result["summary"]
    inp = result["input"]
    out.write("%sagentwall detect%s %s\n" % (C.BOLD, C.NC, result["version"]))
    for f in inp["files"]:
        out.write("  %s: %d lines, %s, %d unparsed\n"
                  % (f["name"], f["lines"], f["format"] or "no known format", f["junk"]))
    if inp["filtered_by_time"]:
        out.write("  %d requests outside --since/--until skipped\n" % inp["filtered_by_time"])
    p = result["period"]
    if p["start"]:
        out.write("  period: %s -> %s\n" % (p["start"], p["end"]))
    for wmsg in result["warnings"]:
        if wmsg.startswith("BLIND: "):
            out.write("  %s[BLIND]%s %s\n" % (C.RED + C.BOLD, C.NC, wmsg[7:]))
        else:
            out.write("  %s[WARN]%s %s\n" % (C.YELLOW, C.NC, wmsg))

    _section(out, "Summary")
    out.write("  %d requests, %s, %d clients\n\n" % (s["requests"], human_bytes(s["bytes"]), s["clients"]))
    rows = []
    colors = {"spoofed": C.RED, "automation": C.RED, "unverified-ai": C.YELLOW,
              "verified-ai": C.MAGENTA, "verified-search": C.GREEN, "human": C.GREEN}
    for key, label in CATEGORIES:
        e = s["categories"][key]
        if not e["requests"]:
            continue
        rows.append((key, label, e["requests"], _pct(e["share"]), human_bytes(e["bytes"]), e["clients"]))
    widths = max([len(r[1]) for r in rows] + [8])
    out.write("  %s%-*s  %8s  %6s  %10s  %7s%s\n" % (C.DIM, widths, "category", "requests", "share",
                                                    "bytes", "clients", C.NC))
    for key, label, n, pct, b, cl in rows:
        out.write("  %s%-*s%s  %8d  %6s  %10s  %7d\n" % (colors.get(key, ""), widths, label, C.NC, n, pct, b, cl))

    if result["operators"]:
        _section(out, "Bot operators")
        rows = []
        for o in result["operators"][:top]:
            bots = ", ".join(_cut(b, 22) for b in list(o["bots"])[:3])
            rows.append((o["operator"], o["requests"], human_bytes(o["bytes"]), o["verified"],
                         o["spoofed"], o["unverifiable"], bots))
        _table(out, ["operator", "requests", "bytes", "verified", "spoofed", "unverif.", "bots"], rows,
               ["<", ">", ">", ">", ">", ">", "<"])

    _section(out, "Spoofed bots")
    if result["spoofers"]:
        rows = [(e["ip"], e["claims"], e["requests"], _cut(e["detail"], 60)) for e in result["spoofers"][:top]]
        _table(out, ["client", "claims to be", "requests", "why"], rows, ["<", "<", ">", "<"])
    else:
        out.write("  none found\n")

    _section(out, "High-score clients (score >= %d)" % result["threshold"])
    if result["high_score_clients"]:
        for e in result["high_score_clients"][:top]:
            out.write("  %s%-3d%s %-39s %6d requests  %s\n"
                      % (C.RED, e["score"], C.NC, e["ip"], e["requests"],
                         ", ".join("%s" % b for b in e["bots"]) or "no bot UA"))
            for r in e["reasons"][:4]:
                out.write("      %s+%-4g%s %s\n" % (C.DIM, r["points"], C.NC, r["detail"]))
    else:
        out.write("  none\n")
    if result["high_score_networks"]:
        _section(out, "High-score networks")
        for e in result["high_score_networks"][:top]:
            out.write("  %s%-3d%s %-39s %6d requests from %d addresses (%d below threshold alone)\n"
                      % (C.RED, e["score"], C.NC, e["network"], e["requests"], e["addresses"],
                         e["addresses_below_threshold"]))
            for r in e["reasons"][:4]:
                out.write("      %s+%-4g%s %s\n" % (C.DIM, r["points"], C.NC, r["detail"]))

    auth = result.get("authenticated_clients") or []
    if auth:
        _section(out, "Authenticated clients (logged in or API keys; not scored, never flagged)")
        for e in auth[:top]:
            sc = e["score"]
            mark = (C.YELLOW + "%-3d" % sc + C.NC) if sc is not None and sc >= result["threshold"] else \
                ("%-3s" % (sc if sc is not None else "-"))
            out.write("  %s %-39s %6d requests authenticated, %d outside the window\n"
                      % (mark, e["ip"], e["requests"], e["unauthenticated_requests"]))
            if sc is not None and sc >= result["threshold"]:
                for r in e["reasons"][:2]:
                    out.write("      %s+%-4g%s %s\n" % (C.DIM, r["points"], C.NC, r["detail"]))
        out.write("  %sA high score here is usually a POS, app or sync job; check it is yours.%s\n"
                  % (C.DIM, C.NC))

    if result["ai_paths"]:
        _section(out, "Paths most requested by AI bots")
        rows = [(_cut(e["path"], 50), e["requests"], ", ".join(list(e["bots"])[:3])) for e in result["ai_paths"]]
        _table(out, ["path", "requests", "bots"], rows, ["<", ">", "<"])

    tl = result["timeline"]
    if tl["hours"]:
        unit = "hour" if tl["bucket_hours"] == 1 else "%d hours" % tl["bucket_hours"]
        _section(out, "Timeline (UTC, one column per %s, from %s)" % (unit, tl["start"]))
        peak = max(tl["series"]["all"])
        for name, label in (("all", "all"), ("human", "humans"), ("ai", "AI bots"), ("automation", "automation")):
            vals = tl["series"][name]
            out.write("  %-10s |%s| max %d\n" % (label, sparkline(vals, peak), max(vals)))
    out.write("\n")
