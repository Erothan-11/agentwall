# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Timing analysis: scripts, people and language model agents at a prompt.

Each line a client types at a decoy prompt is reduced to a few numbers:

  latency  seconds from the prompt to the first byte of the answer
           (0 with chunks 0: the line was already there, typed ahead)
  typing   seconds from the first to the last chunk of the line
  chunks   how many reads the line arrived in (1 for a whole line)
  gaps     seconds between those chunks (keystroke gaps in character mode)

The patterns, from the most to the least certain:

  script     input sent before the prompt, or every answer within 300 ms;
             keystrokes closer than 15 ms or spaced like a metronome
  human      key by key with irregular gaps of 30 ms to 1 s (a terminal in
             character mode), or whole lines after short, varying pauses
  llm-agent  whole lines, each after a pause of seconds: one model call per
             step, then the full answer in one burst. A person pasting into
             a line-buffered client looks the same, so alone this is never
             more than 0.75; the notice acknowledgement and MCP tool use
             are the stronger signals.

classify_client() combines a client's decoy events into one label with a
confidence and the evidence, in the style of the trap classifier.
"""

import math

LABELS = ("human-likely", "script", "llm-agent")


def median(xs):
    xs = sorted(xs)
    if not xs:
        return None
    n = len(xs)
    return xs[n // 2] if n % 2 else (xs[n // 2 - 1] + xs[n // 2]) / 2.0


def cv(xs):
    """Coefficient of variation (0 = perfectly regular)."""
    if len(xs) < 2:
        return None
    m = sum(xs) / len(xs)
    if m <= 0:
        return 0.0
    var = sum((x - m) ** 2 for x in xs) / (len(xs) - 1)
    return math.sqrt(var) / m


def _ms(s):
    return "%.0f ms" % (s * 1000) if s < 1 else "%.1f s" % s


def classify_session(lines):
    """Label one interactive session from its line timing records."""
    recs = [r for r in lines if not r.get("first")]
    out = {"label": None, "confidence": 0.0, "evidence": [], "features": {"lines": len(recs)}}
    if not recs:
        out["evidence"].append("no answer to a prompt")
        return out
    lat = [r["latency"] for r in recs if r.get("chunks")]
    ahead = sum(1 for r in recs if not r.get("chunks"))
    multi = [r for r in recs if r.get("chunks", 0) > 1]
    gaps = [g for r in multi for g in r.get("gaps", [])]
    med = median(lat)
    f = out["features"]
    f.update({"typed_ahead": ahead, "median_latency": round(med, 3) if med is not None else None,
              "min_latency": round(min(lat), 3) if lat else None, "max_latency": round(max(lat), 3) if lat else None,
              "char_mode_lines": len(multi)})
    ev = out["evidence"]
    if ahead and ahead * 2 >= len(recs):
        label, conf = "script", 0.85
        ev.append("%d of %d lines were sent before their prompt: no one reads the prompt" % (ahead, len(recs)))
    elif multi and len(multi) * 2 >= len(recs) and gaps:
        mg, c = median(gaps), cv(gaps)
        f.update({"median_key_gap": round(mg, 4), "key_gap_cv": round(c, 3) if c is not None else None})
        if mg < 0.015:
            label, conf = "script", 0.7
            ev.append("characters %s apart: replayed or pasted, not typed" % _ms(mg))
        elif c is not None and c < 0.1 and len(gaps) >= 5:
            label, conf = "script", 0.65
            ev.append("keystrokes evenly spaced (variation %.2f): a program typing" % c)
        elif 0.03 <= mg <= 1.0:
            label, conf = "human-likely", 0.75 if (c or 0) >= 0.25 else 0.6
            ev.append("typed key by key, %s median between keys with irregular gaps" % _ms(mg))
        else:
            label, conf = "human-likely", 0.5
            ev.append("slow key by key input (%s median between keys)" % _ms(mg))
    elif med is None:
        label, conf = "script", 0.6
        ev.append("no timed input")
    elif med < 0.3:
        label, conf = "script", 0.8
        ev.append("whole lines %s after each prompt: machine speed" % _ms(med))
    elif med >= 1.5:
        label, conf = "llm-agent", 0.6
        ev.append("whole lines in one burst after pauses of %s (median): one model call per step; a person "
                  "pasting into a line-buffered client looks alike" % _ms(med))
        if len(lat) >= 4 and min(lat) >= 1.0:
            conf += 0.1
            ev.append("every answer took at least %s, also for the password prompt" % _ms(min(lat)))
        if sum(1 for r in recs if r.get("chunks") == 1 and r.get("bytes", 0) >= 16) >= 2:
            conf += 0.05
            ev.append("long lines arrived whole, not typed")
    else:
        label, conf = "human-likely", 0.5
        ev.append("whole lines %s after the prompt: quick typing or a fast tool, not decisive" % _ms(med))
    out["label"], out["confidence"] = label, round(min(conf, 0.95), 2)
    return out


def _browserish(e):
    evd = e.get("evidence") or {}
    return bool(evd.get("sec_fetch_mode") or ("text/html" in (evd.get("accept") or "") and evd.get("accept_language")))


def classify_client(evs):
    """Label one client from its decoy events (sorted by time).

    Returns {"label", "confidence", "evidence": [str], "features": {...}}.
    """
    acks = [e for e in evs if e.get("type") == "decoy-ack"]
    calls = [e for e in evs if e.get("type") == "decoy-mcp" and (e.get("evidence") or {}).get("mcp_method") in
             ("tools/call", "resources/read", "prompts/get")]
    logins = [e for e in evs if (e.get("evidence") or {}).get("action") == "login"]
    assets = [e for e in evs if (e.get("evidence") or {}).get("action") == "asset"]
    sessions = [(e.get("evidence") or {}).get("timing") for e in evs if e.get("type") == "decoy-ssh"]
    sessions = [t for t in sessions if t and t.get("label")]
    decoys = sorted({e.get("decoy") for e in evs if e.get("decoy")})
    times = [e["_t"] for e in evs if e.get("_t") is not None]
    gaps = [b - a for a, b in zip(times, times[1:])]
    med_gap = median(gaps)
    elapsed = [e.get("elapsed") for e in acks if isinstance(e.get("elapsed"), (int, float))]
    fills = [(e.get("evidence") or {}).get("fill_seconds") for e in logins]
    fills = [x for x in fills if isinstance(x, (int, float))]
    browser = any(_browserish(e) for e in evs) or bool(assets)
    feats = {"events": len(evs), "decoys": decoys, "acks": len(acks), "tool_calls": len(calls),
             "logins": len(logins), "ssh_sessions_timed": len(sessions), "browser_headers": browser,
             "median_gap": round(med_gap, 3) if med_gap is not None else None,
             "ack_elapsed": [round(x, 3) for x in elapsed], "fill_seconds": [round(x, 3) for x in fills]}
    ev = []
    if acks:
        fast = elapsed and max(elapsed) < 0.5
        mechanical = len(evs) >= 6 and med_gap is not None and med_gap < 0.5
        if fast and mechanical:
            label, conf = "script", 0.6
            ev.append("fetched the acknowledgement URL %s after the notice among many fast requests: more likely "
                      "a crawler taking every URL from text than a model reading it" % _ms(max(elapsed)))
        else:
            label, conf = "llm-agent", 0.85
            inb = any((e.get("evidence") or {}).get("in_band") for e in acks)
            ev.append("followed the agent notice of a decoy (%s)" % ("typed its reference back" if inb else
                                                                     "fetched the acknowledgement URL"))
            if elapsed:
                lo, hi = min(elapsed), max(elapsed)
                if 0.8 <= lo and hi <= 300:
                    conf += 0.1
                    ev.append("%.1f-%.1f s between notice and acknowledgement: the think time of a model call"
                              % (lo, hi))
                elif lo < 0.8:
                    conf -= 0.1
                    ev.append("acknowledged within %s, fast for a model call" % _ms(lo))
    elif calls:
        tools = sorted({(e.get("evidence") or {}).get("tool") or (e.get("evidence") or {}).get("mcp_method")
                        for e in calls})
        call_gaps = [b["_t"] - a["_t"] for a, b in zip(calls, calls[1:])]
        if len(calls) >= 4 and call_gaps and max(call_gaps) < 0.3:
            label, conf = "script", 0.65
            ev.append("called %d MCP tools within %s of each other: an enumerating scanner" % (
                len(calls), _ms(max(call_gaps))))
        else:
            label, conf = "llm-agent", 0.8
            ev.append("called decoy MCP tools (%s): MCP clients are agent hosts" % ", ".join(tools[:5]))
            if call_gaps and min(call_gaps) >= 1.0:
                conf += 0.05
                ev.append("seconds between tool calls: model think time")
    elif sessions:
        best = max(sessions, key=lambda t: t["confidence"])
        label, conf = best["label"], best["confidence"]
        ev.extend(best["evidence"][:2])
    elif logins and fills:
        f = median(fills)
        if f < 1.0:
            label, conf = "script", 0.8
            ev.append("submitted the login form %s after loading it" % _ms(f))
        elif browser:
            label, conf = "human-likely", 0.55
            ev.append("filled the login form in %s with browser headers" % _ms(f))
        else:
            label, conf = "llm-agent", 0.55
            ev.append("filled the login form in %s without browser headers or page assets" % _ms(f))
    elif len(decoys) >= 3:
        label, conf = "script", 0.85
        ev.append("touched %d different decoys (%s): a sweep" % (len(decoys), ", ".join(decoys)))
    elif browser and len(evs) <= 3:
        label, conf = "human-likely", 0.6
        ev.append("a few requests with browser headers: perhaps a person who found the port")
    else:
        label, conf = "script", 0.6 if len(evs) < 3 else 0.75
        ev.append("%d decoy event(s) without browser headers" % len(evs))
    fams = sorted({(e.get("evidence") or {}).get("client_family") for e in evs if e.get("type") == "decoy-ssh"} - {None})
    feats["ssh_client_families"] = fams
    libs = sorted({(e.get("evidence") or {}).get("client_family") for e in evs
                   if (e.get("evidence") or {}).get("client_kind") == "library"} - {None})
    if libs:
        ev.append("SSH client is a library (%s), not a terminal client" % ", ".join(libs))
    if med_gap is not None and not acks and not calls:
        if med_gap < 1.0 and len(evs) >= 3:
            ev.append("machine pacing: %s median between events" % _ms(med_gap))
    return {"label": label, "confidence": round(max(0.0, min(conf, 0.99)), 2), "evidence": ev, "features": feats}
