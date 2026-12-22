# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""robots.txt, ai.txt and an optional llms.txt skeleton.

robots.txt is a request, not a control: honest crawlers follow it, the rest
are handled by the server-side targets. Groups are derived by asking the
policy what it would do with each declared crawler when it is who it says.
"""

import math

from ..policy import BLOCKING

GET = "GET"


def applies(rule, flag, cat, vstate, bot, method):
    if rule.flags and flag not in rule.flags:
        return False
    if rule.categories and cat not in rule.categories:
        return False
    if rule.vstates and vstate not in rule.vstates:
        return False
    if rule.bots is not None and bot not in rule.bots:
        return False
    if rule.methods and method not in rule.methods:
        return False
    return True


def robots_pattern(p):
    """Our patterns are robots.txt patterns already; a trailing '*' adds nothing."""
    return p[:-1] if p.endswith("*") and len(p) > 1 else p


def decide(policy, cat, vstate, bot):
    """Return (lines, final action, deciding entry) for a crawler in that class."""
    disallow, allow = [], []
    for r in policy.rules:
        if not applies(r, "", cat, vstate, bot, GET):
            continue
        if r.paths is None:
            final = r
            break
        for p in (robots_pattern(x) for x in r.paths):
            if r.action in BLOCKING:
                if p not in allow and p not in disallow:
                    disallow.append(p)
            elif p not in disallow and p not in allow:
                allow.append(p)
    else:
        final = None
        for r in policy.fallbacks:
            if applies(r, "", cat, vstate, bot, GET):
                final = r
                break
    lines = []
    if final.action in BLOCKING:
        lines += ["Allow: %s" % p for p in allow]
        lines.append("Disallow: /")
    else:
        lines += ["Disallow: %s" % p for p in disallow]
        if not disallow:
            lines.append("Allow: /")
        if final.action in ("limit", "tarpit") and final.rate:
            per_s = final.rate[0] if final.rate[1] == "s" else final.rate[0] / 60.0
            lines.append("Crawl-delay: %d" % max(1, int(math.ceil(1.0 / per_s))))
    return lines, final.action, final


def _signals(content):
    out = []
    flags = [("search", content.get("search")), ("ai-input", content.get("ai_input")),
             ("ai-train", content.get("training"))]
    if "content-signal" in content["signals"]:
        vals = ["%s=%s" % (k, "yes" if v else "no") for k, v in flags if v is not None]
        if vals:
            out.append("Content-Signal: " + ", ".join(vals))
    if "content-usage" in content["signals"]:
        vals = usage_values(content)
        if vals:
            out.append("Content-Usage: " + vals)
    return out


def usage_values(content):
    """IETF aipref vocabulary (draft-ietf-aipref-vocab): train-ai, ai-use, search."""
    pairs = [("train-ai", content.get("training")), ("ai-use", content.get("ai_input")),
             ("search", content.get("search"))]
    return ", ".join("%s=%s" % (k, "y" if v else "n") for k, v in pairs if v is not None)


def robots_txt(ctx):
    pol = ctx.policy
    signals = _signals(pol.content)
    out = [ctx.header("robots").rstrip("\n")]
    out.append("#")
    out.append("# robots.txt asks; it does not enforce. The server-side configs built from the")
    out.append("# same policy block clients that ignore it or pretend to be someone else.")
    if signals:
        out.append("#")
        out.append("# Usage preference lines below are emerging and not binding on anyone:")
        if "content-signal" in pol.content["signals"]:
            out.append("#   Content-Signal: Content Signals Policy, https://contentsignals.org/")
            out.append("#     search    building a search index and showing links and short excerpts")
            out.append("#     ai-input  using pages as input to AI answers (retrieval, grounding)")
            out.append("#     ai-train  training or fine-tuning AI models")
        if "content-usage" in pol.content["signals"]:
            out.append("#   Content-Usage: IETF aipref drafts (draft-ietf-aipref-vocab, -attach);")
            out.append("#     train-ai = AI training, ai-use = input to AI models, search = search;")
            out.append("#     y allows, n disallows.")
        out.append("#   Crawlers that do not know these lines ignore them (RFC 9309, section 2.2.4).")

    groups = []        # [tokens, lines, reasons]
    by_lines = {}
    star_lines, star_action, star_rule = decide(pol, "unverified-bot-ua", "unverifiable", "")
    for sig in ctx.sigs:
        if sig.is_library or sig.generic:
            continue
        cat, vstate = ctx.honest_class(sig)
        lines, action, entry = decide(pol, cat, vstate, sig.name)
        if sig.robots_token and sig.purpose == "training" and pol.content.get("training") is False \
                and action not in BLOCKING:
            lines, entry = ["Disallow: /"], None
            reason = "[content] training = no"
        else:
            reason = entry.section if entry is not None else ""
        if lines == star_lines:
            continue
        key = tuple(lines)
        if key in by_lines:
            g = by_lines[key]
            g[0].extend(t for t in sig.tokens if t not in g[0])
            if reason not in g[2]:
                g[2].append(reason)
        else:
            g = [list(sig.tokens), lines, [reason]]
            by_lines[key] = g
            groups.append(g)

    traps = ctx.options.get("traps")
    trap_lines = []
    if traps:
        from ..traps.hidden import robots_lines
        trap_lines = robots_lines(traps.prefix)
        out.append("#")
        out.append("# %s is a trap for clients that ignore robots.txt (agentwall traps). Crawlers" % traps.prefix)
        out.append("# that honour this file never request it, so their ranking is not affected.")

    def with_traps(lines):
        if not trap_lines or "Disallow: /" in lines:
            return lines
        rest = [l for l in lines if l != "Allow: /"]
        return [l for l in rest if not l.startswith("Crawl-delay")] + trap_lines + \
            [l for l in rest if l.startswith("Crawl-delay")]

    out.append("")
    out.append("# Everyone else (%s)" % star_rule.section)
    out.append("User-agent: *")
    out.extend(with_traps(star_lines))
    if not star_lines[-1:] == ["Disallow: /"]:
        out.extend(signals)
    for tokens, lines, reasons in groups:
        out.append("")
        out.append("# %s" % ", ".join(r for r in reasons if r))
        out.extend("User-agent: %s" % t for t in tokens)
        out.extend(with_traps(lines))
        if "Disallow: /" not in lines:
            out.extend(signals)
    sitemap = ctx.options.get("sitemap")
    if sitemap:
        out.append("")
        out.append("Sitemap: %s" % sitemap)
    return "\n".join(out) + "\n"


def ai_txt(ctx):
    training = ctx.policy.content.get("training")
    out = [ctx.header("robots").rstrip("\n"),
           "#",
           "# ai.txt follows the convention proposed by Spawning (https://spawning.ai/ai-txt).",
           "# It is not a standard and only tools that chose to read it honour it.",
           "# Generated from [content] training = %s." % ("no" if training is False else "yes"),
           "",
           "User-Agent: *"]
    out.append("Disallow: /" if training is False else "Allow: /")
    return "\n".join(out) + "\n"


def llms_txt(ctx):
    c = ctx.policy.content
    name = c.get("site_name") or "Site name"
    summary = c.get("site_summary") or "One or two sentences that say what this site is and who it is for."
    return "\n".join([
        "# %s" % name,
        "",
        "> %s" % summary,
        "",
        "<!-- Skeleton generated by agentwall from %s. llms.txt (https://llmstxt.org/) is a" % (
            ctx.policy.path.replace("\\", "/").rsplit("/", 1)[-1]),
        "     proposal: list the pages you want language models to read, with one line each. -->",
        "",
        "## Main pages",
        "",
        "- [Home](/): what a visitor finds here",
        "",
        "## Optional",
        "",
        "- [About](/about/): who runs the site",
        "",
    ])


def build(ctx):
    files = {"robots/robots.txt": robots_txt(ctx)}
    if ctx.policy.content.get("ai_txt", True) and ctx.policy.content.get("training") is not None:
        files["robots/ai.txt"] = ai_txt(ctx)
    if ctx.policy.content.get("llms_txt") or ctx.options.get("llms_txt"):
        files["robots/llms.txt"] = llms_txt(ctx)
    return files

