# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""'agentwall vpatch': inventory, update, check, rules, apply, status, expire."""

import json
import os
import shlex
import subprocess
import sys
import time

from .. import __version__
from ..report import C, _section, _table
from . import apply as ap
from . import feeds, inventory, match, rules
from .config import Config

EXIT_OK, EXIT_ALERT, EXIT_ERROR = 0, 1, 2
LEVELS = ("critical", "high", "medium", "low", "kev", "none")


def add_parser(sub):
    p = sub.add_parser("vpatch", help="inventory, vulnerability match and temporary virtual patches",
                       description="Match installed WordPress core, plugins and themes against CISA KEV, "
                                   "EPSS and WordPress vulnerability feeds, and write temporary deny rules "
                                   "for vulnerable endpoints until the component is updated.")
    ps = p.add_subparsers(dest="vpatch_command", metavar="SUBCOMMAND")

    def common(x, inv=True):
        x.add_argument("--config", metavar="FILE", help="vpatch.ini (default: $AGENTWALL_VPATCH_CONFIG)")
        if inv:
            x.add_argument("--inventory", metavar="FILE", help="inventory JSON instead of [inventory]")
            x.add_argument("--exposure", metavar="REPORT", help="'exposure --json' report: add passive versions")
            packages_arg(x)
        x.add_argument("--no-color", action="store_true")

    def packages_arg(x):
        x.add_argument("--packages", metavar="[KIND:]FILE", action="append",
                       help="also read packages from a lock file, SBOM, dpkg/apk database or 'docker save' tarball "
                            "(repeatable; see docs/vpatch.md)")

    i = ps.add_parser("inventory", help="run the read-only WP-CLI commands and read package files; print the "
                                        "inventory JSON")
    common(i, inv=False)
    packages_arg(i)
    i.add_argument("-o", "--output", metavar="FILE")

    u = ps.add_parser("update", help="download the feeds into the cache (the only command that goes online)")
    common(u)
    u.add_argument("--timeout", type=float, default=300.0, metavar="SEC")

    c = ps.add_parser("check", help="match the inventory against the cached feeds")
    common(c)
    c.add_argument("--json", action="store_true")
    c.add_argument("-o", "--output", metavar="FILE")
    c.add_argument("--fail-on", choices=LEVELS, help="exit 1 at this level or above (default: [vpatch] fail_on, high)")
    c.add_argument("--update", action="store_true", help="run 'vpatch update' first")
    c.add_argument("--no-alerts", action="store_true")
    c.add_argument("--all", action="store_true", help="list low matches too")

    r = ps.add_parser("rules", help="print or write the rules that apply would produce (no state change)")
    common(r)
    r.add_argument("--target", default="", metavar="LIST", help="nginx,apache,traefik,modsecurity,cloudflare or all")
    r.add_argument("-o", "--output", metavar="DIR", help="write the files here instead of printing them")

    a = ps.add_parser("apply", help="add virtual patches for vulnerable components (dry run unless --write)")
    common(a)
    a.add_argument("--write", action="store_true", help="write, test and reload (default: show the diff)")

    s = ps.add_parser("status", help="active virtual patches and when they expire")
    common(s, inv=False)
    s.add_argument("--json", action="store_true")

    e = ps.add_parser("expire", help="remove patches whose component is fixed or whose TTL ended")
    common(e)
    e.add_argument("--write", action="store_true")
    e.add_argument("--ttl-only", action="store_true", help="do not run the inventory; only drop ended TTLs")
    return p


def _cfg(args):
    path = getattr(args, "config", None) or os.environ.get("AGENTWALL_VPATCH_CONFIG")
    return Config(path) if path else Config()


def _color(args, out):
    if getattr(args, "no_color", False) or os.environ.get("NO_COLOR") or not out.isatty():
        C.disable()


# --------------------------------------------------------------- inventory

def _prefixes(cfg):
    return inventory.wpcli_prefixes(command=cfg.get("inventory", "command", "wp"),
                                    path=cfg.get("inventory", "path", ""),
                                    containers=cfg.list("inventory", "containers"),
                                    docker=cfg.get("inventory", "docker", "docker"),
                                    user=cfg.get("inventory", "user", ""),
                                    extra=cfg.get("inventory", "extra_args", ""))


def package_components(cfg, args, warn):
    """Packages from [inventory] packages and --packages, and apps from [inventory] apps."""
    from . import packages
    out = []
    specs = cfg.package_specs() + list(getattr(args, "packages", None) or [])
    for spec in specs:
        cs, notes = packages.load(spec, cfg.path_value("inventory", "os_release", ""))
        for n in notes:
            warn("inventory: " + n)
        out.extend(cs)
    for name, ver in cfg.apps():
        out.append(inventory.app_component("local", name, ver, "declared", "high"))
    return out


def load_components(cfg, args, warn):
    """Components from --inventory, [inventory] file or WP-CLI, plus passive ones if asked."""
    comps = []
    src = getattr(args, "inventory", None)
    extra = package_components(cfg, args, warn)
    if src:
        comps = inventory.load_file(src)
    elif cfg.inventory_source() == "file":
        comps = inventory.load_file(cfg.path_value("inventory", "file", ""))
    elif cfg.inventory_source() == "none":
        pass
    elif (cfg.path or cfg.get("inventory", "command")) and not (extra and not cfg.cp.has_section("inventory")):
        sites, errors = inventory.collect_wpcli(_prefixes(cfg), cfg.float("inventory", "timeout", 60))
        for e in errors:
            warn("inventory: " + e)
        if not sites:
            raise ValueError("inventory: WP-CLI gave nothing (%s)" % ("; ".join(errors) or "no install"))
        comps = inventory.components({"sites": sites})
    elif not extra:
        raise ValueError("no inventory: give --inventory FILE, --packages FILE or a config with [inventory]")
    comps = comps + extra
    exp = getattr(args, "exposure", None) or cfg.path_value("inventory", "exposure_report", "")
    if exp:
        with open(exp, encoding="utf-8") as f:
            passive = inventory.from_exposure(json.load(f))
        have = {(c.site, c.key) for c in comps}
        add = [p for p in passive if (p.site, p.key) not in have]
        if add and not cfg.bool("vpatch", "include_passive", True):
            warn("%d passive version(s) ignored ([vpatch] include_passive = no)" % len(add))
        else:
            comps.extend(add)
    return comps


# ------------------------------------------------------------------- feeds

def _store(cfg):
    return feeds.FeedStore(cfg.cache_dir)


def wp_feeds(cfg):
    out = []
    if cfg.bool("feed:wordfence", "enabled", True):
        out.append(feeds.Wordfence(cfg.get("feed:wordfence", "url", feeds.WORDFENCE_URL), cfg.wordfence_key()))
    if cfg.bool("feed:local", "enabled", bool(cfg.get("feed:local", "file"))):
        out.append(feeds.LocalFeed(cfg.path_value("feed:local", "file", "")))
    return out


def _epss(cfg):
    return feeds.EPSS(cfg.get("feed:epss", "mode", "api"), cfg.get("feed:epss", "url", feeds.EPSS_API),
                      cfg.get("feed:epss", "csv_url", feeds.EPSS_CSV))


def _osv(cfg):
    from . import osv
    if not cfg.bool("feed:osv", "enabled", True):
        return None
    return osv.OSV(cfg.get("feed:osv", "mode", "api"), cfg.get("feed:osv", "url", osv.OSV_API),
                   cfg.get("feed:osv", "zip_url", osv.OSV_ZIP), cfg.list("feed:osv", "ecosystems"))


def _records(cfg, store, with_osv=True):
    for f in wp_feeds(cfg):
        for r in f.records(store) or ():
            yield r
    o = _osv(cfg) if with_osv else None
    if o is not None:
        for r in o.records(store) or ():
            yield r


def _curated(cfg):
    paths = []
    if cfg.bool("rules", "builtin", True):
        paths.append(rules.DEFAULT_RULES)
    extra = cfg.path_value("rules", "file", "")
    if extra:
        paths.append(extra)
    return rules.load(paths)


def run_match(cfg, comps, store, warn):
    kev = {}
    if cfg.bool("feed:kev", "enabled", True):
        kev = feeds.KEV(cfg.get("feed:kev", "url", feeds.KEV_URL)).load(store)
    epss = _epss(cfg).scores(store) if cfg.bool("feed:epss", "enabled", True) else {}
    max_age = cfg.float("vpatch", "max_age", 2)
    for name in [f.name for f in wp_feeds(cfg) if f.name != "local"] + (["kev"] if cfg.bool("feed:kev", "enabled", True) else []):
        age = store.age_days(name)
        if age is None:
            warn("feed %s is not in the cache; run 'agentwall vpatch update'" % name)
        elif age > max_age:
            warn("feed %s is %.1f days old (max_age %g); run 'agentwall vpatch update'" % (name, age, max_age))
    pkgs = [c for c in comps if c.ecosystem and c.type in ("package", "app")]
    o = _osv(cfg)
    if pkgs and o is not None:
        age = store.age_days("osv")
        if age is None:
            warn("feed osv is not in the cache; run 'agentwall vpatch update'")
        elif age > max_age:
            warn("feed osv is %.1f days old (max_age %g); run 'agentwall vpatch update'" % (age, max_age))
        elif o.mode == "api":
            from .osv import query_key
            asked = o.queried(store)
            new = {query_key(c.ecosystem, c.name, c.version) for c in pkgs if c.version} - set(asked)
            if new:
                warn("%d package version(s) were not in the last OSV query; run 'agentwall vpatch update'" % len(new))
    curated = _curated(cfg)
    ms, stats = match.find(comps, _records(cfg, store), kev, epss, cfg.float("vpatch", "epss_high", 0.1), curated)
    if any(c.type == "app" for c in comps):
        ms = sorted(ms + match.curated_apps(comps, curated, kev, epss, cfg.float("vpatch", "epss_high", 0.1), ms),
                    key=lambda m: m.sort_key())
    if kev and any(c.type == "app" for c in comps):
        from . import apps
        extra = match.kev_products(comps, kev, ms, apps.load(), recent_days=cfg.float("vpatch", "kev_product_days", 365))
        ms = sorted(ms + extra, key=lambda m: m.sort_key())
    if cfg.bool("feed:epss", "enabled", True):
        missing = sorted({c for m in ms if m.how != "kev-product" for c in m.cves if c not in epss})
        if missing:
            warn("%d matched CVE(s) without an EPSS score in the cache; run 'agentwall vpatch update'" % len(missing))
    return ms, stats, curated, kev


def cmd_update(cfg, args, out, warn):
    store = _store(cfg)
    failed = done = 0

    def report(name, fn):
        nonlocal failed, done
        try:
            n = fn()
            out.write("  [OK]   %-10s %s record(s)\n" % (name, n))
            done += 1
        except Exception as e:  # network, HTTP and parse errors of one feed must not stop the others
            out.write("  [FAIL] %-10s %s\n" % (name, str(e) or e.__class__.__name__))
            failed += 1

    out.write("Updating feeds into %s\n" % store.dir)
    if cfg.bool("feed:kev", "enabled", True):
        report("kev", lambda: feeds.KEV(cfg.get("feed:kev", "url", feeds.KEV_URL)).update(store, timeout=args.timeout))
    for f in wp_feeds(cfg):
        if f.name == "wordfence" and not f.api_key:
            out.write("  [SKIP] wordfence  no API key ([feed:wordfence] api_key_env, default "
                      "AGENTWALL_WORDFENCE_KEY); free with a wordfence.com account\n")
            continue
        report(f.name, lambda f=f: f.update(store, timeout=args.timeout))
    comps, inv_error = None, None
    try:
        comps = load_components(cfg, args, warn)
    except (OSError, ValueError) as e:
        inv_error = e
    o = _osv(cfg)
    if o is not None:
        pkgs = [c for c in comps or [] if c.ecosystem and c.type in ("package", "app")]
        if pkgs or (o.mode == "zip" and o.ecosystems):
            report("osv", lambda: o.update(store, pkgs, timeout=args.timeout))
        else:
            out.write("  [SKIP] osv        no packages or apps in the inventory\n")
    if cfg.bool("feed:epss", "enabled", True):
        cves = set()
        try:
            if comps is None:
                raise inv_error
            ms, _s, _c, _k = run_match(cfg, comps, store, lambda m: None)
            cves = {c for m in ms for c in m.cves}
        except (OSError, ValueError) as e:
            warn("EPSS: no inventory to pick CVEs from (%s)" % e)
        if cves:
            report("epss", lambda: _epss(cfg).update(store, cves, timeout=min(args.timeout, 60)))
        else:
            out.write("  [SKIP] epss       no matched CVEs to score\n")
    if failed and not done:
        return EXIT_ERROR
    return EXIT_ALERT if failed else EXIT_OK


# ------------------------------------------------------------------- check

def _fmt_epss(m):
    if not m.epss:
        return "-"
    return "%.3f p%d" % (m.epss[0], int((m.epss[1] or 0) * 100))


def render(ms, stats, comps, out, show_all=False, attribution=()):
    out.write("agentwall vpatch %s\n" % __version__)
    sites = sorted({c.site for c in comps})
    out.write("  %d component(s) on %d site(s), %d feed record(s) read\n" % (len(comps), len(sites), stats["records"]))
    if stats.get("unknown_version_skipped"):
        out.write("  %d record(s) skipped for components whose version is unknown\n" % stats["unknown_version_skipped"])
    if stats.get("cannot_compare"):
        out.write("  %d record(s) not compared: no version comparator for %s (only exact versions listed by "
                  "the record, or OSV.dev's own answer in api mode, are used)\n"
                  % (stats["cannot_compare"], ", ".join(stats.get("cannot_compare_ecosystems") or ["?"])))
    counts = {lv: sum(1 for m in ms if m.priority == lv) for lv in match.LEVELS}
    out.write("  matches: %s\n" % ", ".join("%s %d" % (lv, counts[lv]) for lv in match.LEVELS))
    shown = ms if show_all else [m for m in ms if m.priority != "low"]
    if not ms:
        out.write("\nNo known vulnerability matches the inventory.\n")
        return
    _section(out, "Matches (highest priority first)")
    rows = []
    for m in shown:
        c = m.comp
        if c.type == "package":
            comp = "%s (%s)" % (c.name, c.ecosystem)
        elif c.type == "app":
            comp = c.slug + " (app)"
        else:
            comp = c.slug if c.type != "theme" else c.slug + " (theme)"
        if c.confidence == "low":
            comp += " [passive]"
        cves = ",".join(m.cves[:3]) + ("+%d" % (len(m.cves) - 3) if len(m.cves) > 3 else "") if m.cves else "-"
        rows.append((m.priority, c.site, comp, c.version or "?", m.fixed_in or "none", cves,
                     "product" if m.how == "kev-product" else "yes" if m.in_kev else "no", _fmt_epss(m),
                     "%.1f" % m.cvss if m.cvss is not None else "-", m.exploited, m.action()))
    _table(out, ["priority", "site", "component", "installed", "fixed in", "CVE", "KEV", "EPSS", "CVSS",
                 "exploited", "action"], rows)
    if len(shown) < len(ms):
        out.write("  (+%d low; --all to list them)\n" % (len(ms) - len(shown)))
    titled = [m for m in shown[:20]]
    if titled:
        _section(out, "Details")
        for m in titled:
            out.write("  %s %s@%s: %s\n" % (m.priority, m.comp.slug, m.comp.version or "?", m.rec.get("title", "")[:150]))
            if m.rec.get("link"):
                out.write("      %s\n" % m.rec["link"])
    for a in attribution:
        out.write("\n%s\n" % a)


def _alert(cfg, state, ms, warn):
    from ..respond.alerts import RespondNotifier
    levels = cfg.list("alerts", "on", "critical high")
    pick = []
    for m in ms:
        if m.key in state.alerted:
            continue
        if m.priority in levels or ("kev" in levels and m.in_kev):
            pick.append(m)
    if not pick:
        return 0
    a = "alerts"
    n = RespondNotifier(ntfy=cfg.get(a, "ntfy"), webhook=cfg.get(a, "webhook"), ntfy_token=cfg.get(a, "ntfy_token"),
                        mail_to=cfg.list(a, "mail_to"), mail_from=cfg.get(a, "mail_from"),
                        smtp_host=cfg.get(a, "smtp_host"), smtp_port=cfg.int(a, "smtp_port", 25),
                        smtp_user=cfg.get(a, "smtp_user"),
                        smtp_password=os.environ.get(cfg.get(a, "smtp_password_env", "AGENTWALL_SMTP_PASSWORD"), ""),
                        smtp_starttls=cfg.bool(a, "smtp_starttls", False), on=("vpatch",),
                        min_interval=cfg.float(a, "min_interval", 0), max_per_hour=cfg.int(a, "max_per_hour", 30),
                        timeout=cfg.float(a, "timeout", 10))
    if not n.enabled:
        return 0
    lines = []
    for m in pick[:30]:
        lines.append("%s %s: %s@%s %s%s -> %s" % (m.priority.upper(), m.comp.site, m.comp.slug, m.comp.version or "?",
                                                 ",".join(m.cves) or m.rec.get("id", ""), " KEV" if m.in_kev else "",
                                                 m.action()))
    if len(pick) > 30:
        lines.append("(+%d more; run 'agentwall vpatch check')" % (len(pick) - 30))
    top = pick[0]
    title = "agentwall vpatch: %d new %s match(es)" % (len(pick), top.priority)
    n("vpatch", title, "\n".join(lines), {"matches": [m.as_dict() for m in pick[:30]]}, force=True)
    n.close(wait=cfg.float(a, "timeout", 10) + 1)
    now = time.time()
    for m in pick:
        state.alerted[m.key] = now
    return len(pick)


def cmd_check(cfg, args, out, warn):
    if args.update:
        cmd_update(cfg, argparse_ns(args, timeout=300.0), sys.stderr, warn)
    comps = load_components(cfg, args, warn)
    store = _store(cfg)
    ms, stats, _curated, _kev = run_match(cfg, comps, store, warn)
    attribution = [f.attribution for f in wp_feeds(cfg) if f.attribution and store.entry(f.name)]
    dbs = {m.rec.get("database") for m in ms if m.rec.get("source") == "osv" and m.rec.get("database")}
    if dbs:
        from .osv import attribution as osv_attr
        attribution.append(osv_attr(dbs))
    if args.json:
        doc = {"version": __version__, "components": [c.as_dict() for c in comps], "stats": stats,
               "matches": [m.as_dict() for m in ms], "attribution": attribution}
        out.write(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    else:
        render(ms, stats, comps, out, args.all, attribution)
    if not args.no_alerts and (cfg.get("alerts", "ntfy") or cfg.get("alerts", "webhook") or cfg.get("alerts", "mail_to")):
        state = ap.State(cfg.state_path)
        sent = _alert(cfg, state, ms, warn)
        if sent:
            state.save()
    level = args.fail_on or cfg.get("vpatch", "fail_on", "high")
    return EXIT_ALERT if match.at_least(ms, level) else EXIT_OK


class argparse_ns:
    def __init__(self, base, **kw):
        self.__dict__.update(vars(base))
        self.__dict__.update(kw)


# ------------------------------------------------------------- rules/apply

def _writer(cfg, dry_run, out, targets=None):
    return ap.Writer(cfg.path_value("apply", "directory", ""), targets or cfg.list("apply", "targets", "nginx"),
                     cfg.test_commands(), cfg.reload_command(), dry_run, out, cfg.float("apply", "timeout", 30),
                     tuple(cfg.list("apply", "traefik_entrypoints", "websecure")), cfg.bool("apply", "traefik_tls", True))


def _plan(cfg, args, warn, state, now=None):
    comps = load_components(cfg, args, warn)
    store = _store(cfg)
    ms, _stats, curated, _kev = run_match(cfg, comps, store, warn)
    if not cfg.bool("vpatch", "include_passive", True):
        comps = [c for c in comps if c.confidence != "low"]
    added, refreshed = ap.plan(state, curated, comps, ms, cfg.ttl(), now, cfg.get("rules", "fallback", "none"),
                               cfg.bool("vpatch", "include_unknown", False))
    return comps, ms, curated, added, refreshed


def cmd_rules(cfg, args, out, warn):
    state = ap.State(None)
    _comps, _ms, curated, added, _r = _plan(cfg, args, warn, state)
    targets = [t.strip() for t in (args.target or "").split(",") if t.strip()]
    if targets == ["all"]:
        from ..targets.deny import TARGETS
        targets = list(TARGETS)
    targets = targets or cfg.list("apply", "targets", "nginx")
    from ..targets import deny
    files = deny.build(ap.deny_rules(state, curated), targets, "vpatch",
                       tuple(cfg.list("apply", "traefik_entrypoints", "websecure")), cfg.bool("apply", "traefik_tls", True))
    if args.output:
        os.makedirs(args.output, exist_ok=True)
        for name, text in sorted(files.items()):
            with open(os.path.join(args.output, name), "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
        out.write("%d rule(s) (%s) into %s:\n" % (len(added), ", ".join(added) or "none", args.output))
        for name in sorted(files):
            out.write("  %s\n" % name)
    else:
        for name, text in sorted(files.items()):
            out.write("==> %s <==\n%s\n" % (name, text))
    return EXIT_OK


def _update_hook(cfg, comps, ms, dry, out, warn):
    mode = cfg.get("update", "update", "no")
    if mode == "no":
        return
    cmd = shlex.split(cfg.get("update", "command", "wp-safe-update"))
    tmpl = cfg.get("update", "target", "")
    state_dir = os.path.dirname(cfg.state_path) or "."
    seen = set()
    for m in ms:
        c = m.comp
        if c.type not in ("plugin", "theme") or not m.fixed_in or m.priority not in ("critical", "high"):
            continue
        if c.confidence == "low" or (c.site, c.key) in seen:
            continue
        seen.add((c.site, c.key))
        others = sorted({o.slug for o in comps if o.site == c.site and o.type == c.type and o.slug != c.slug})
        excl = os.path.join(state_dir, "vpatch-update-%s-%s.exclude" % (c.site.replace("/", "_"), c.slug))
        if c.site in cfg.list("inventory", "containers"):
            target = ["--container", c.site]
        elif tmpl:
            target = shlex.split(tmpl.replace("{site}", c.site))
        else:
            target = ["--path", cfg.get("inventory", "path", "/var/www/html")]
        argv = cmd + target + ["--name", c.site, "--plugins" if c.type == "plugin" else "--themes",
                               "--exclude-file", excl]
        line = " ".join(shlex.quote(a) for a in argv)
        if mode == "print" or dry:
            out.write("update (%s@%s -> %s): %s\n" % (c.slug, c.version, m.fixed_in, line))
            continue
        os.makedirs(state_dir, exist_ok=True)
        with open(excl, "w", encoding="utf-8", newline="\n") as f:
            f.write("# written by agentwall vpatch: every other %s, so only %s is updated\n" % (c.type, c.slug))
            f.write("".join(o + "\n" for o in others))
        out.write("running: %s\n" % line)
        try:
            p = subprocess.run(argv, stdin=subprocess.DEVNULL, timeout=cfg.float("update", "timeout", 1800))
            if p.returncode != 0:
                warn("update of %s on %s exited with %d" % (c.slug, c.site, p.returncode))
        except (OSError, subprocess.TimeoutExpired) as e:
            warn("update of %s on %s failed: %s" % (c.slug, c.site, e))


def _finish(cfg, state, writer, out, warn, changed_state=True):
    res = writer.write(ap.deny_rules(state, _curated(cfg)))
    if res["dry_run"]:
        out.write("dry run: nothing written (use --write, or [apply] dry_run = no)\n")
        return EXIT_OK
    if res["error"]:
        warn(res["error"])
        if res["restored"]:
            return EXIT_ERROR
    if res["changed"]:
        out.write("wrote %s\n" % ", ".join(res["files"][n] for n in res["changed"]))
    if changed_state:
        state.save()
    return EXIT_ALERT if res["error"] else EXIT_OK


def _dry(cfg, args):
    if getattr(args, "write", False):
        return False
    return cfg.bool("apply", "dry_run", True)


def cmd_apply(cfg, args, out, warn):
    state = ap.State(cfg.state_path)
    dry = _dry(cfg, args)
    now = time.time()
    gone = ap.expire(state, [], now, inventory_ok=False)
    comps, ms, curated, added, refreshed = _plan(cfg, args, warn, state, now)
    for n, why in gone:
        out.write("expired %s: %s\n" % (n, why))
    for n in added:
        e = state.rules[n]
        out.write("add     %s: %s, %s, until %s\n" % (n, "; ".join(e["covers"]), " ".join(e["cves"]) or "-", e["expires"]))
    for n in refreshed:
        out.write("renew   %s: until %s\n" % (n, state.rules[n]["expires"]))
    if not (added or refreshed or gone):
        out.write("no virtual patch applies to the inventory\n")
    unpatched = [m for m in ms if m.priority in ("critical", "high") and not m.rules]
    for m in unpatched[:20]:
        out.write("note    %s@%s on %s (%s): no endpoint rule known; %s\n" % (
            m.comp.slug, m.comp.version or "?", m.comp.site, ",".join(m.cves) or m.rec.get("id", ""), m.action()))
    rc = _finish(cfg, state, _writer(cfg, dry, out), out, warn)
    _update_hook(cfg, comps, ms, dry or rc == EXIT_ERROR, out, warn)
    return rc


def cmd_expire(cfg, args, out, warn):
    state = ap.State(cfg.state_path)
    dry = _dry(cfg, args)
    comps, ok = [], False
    if not args.ttl_only:
        comps = load_components(cfg, args, warn)
        ok = True
    gone = ap.expire(state, comps, time.time(), inventory_ok=ok)
    for n, why in gone:
        out.write("remove  %s: %s\n" % (n, why))
    if not gone:
        out.write("nothing to expire (%d active)\n" % len(state.rules))
    return _finish(cfg, state, _writer(cfg, dry, out), out, warn, bool(gone))


def cmd_status(cfg, args, out, warn):
    state = ap.State(cfg.state_path)
    now = time.time()
    rows = []
    for name in sorted(state.rules):
        e = state.rules[name]
        left = ap._ts(e.get("expires")) - now
        rows.append((name, e.get("kind", ""), "; ".join(e.get("covers", [])), " ".join(e.get("cves", [])) or "-",
                     e.get("fixed") or "-", e.get("expires", ""), "%.1fd" % (left / 86400) if left > 0 else "ended"))
    if args.json:
        out.write(json.dumps({"state": cfg.state_path, "rules": state.rules}, indent=2, sort_keys=True) + "\n")
        return EXIT_OK
    out.write("agentwall vpatch status: %d active rule(s), state %s\n" % (len(rows), cfg.state_path))
    if rows:
        _table(out, ["rule", "kind", "covers", "CVE", "fixed", "expires", "left"], rows)
    d = cfg.path_value("apply", "directory", "")
    if d:
        for t in cfg.list("apply", "targets", "nginx"):
            from ..targets.deny import build
            for name in build([], [t]):
                p = os.path.join(d, name)
                out.write("  %s %s\n" % ("present" if os.path.exists(p) else "missing", p))
    return EXIT_OK


def cmd_inventory(cfg, args, out, warn):
    extra = package_components(cfg, args, warn)
    sites, errors = [], []
    if cfg.inventory_source() == "wp-cli" and not (extra and not cfg.cp.has_section("inventory")):
        sites, errors = inventory.collect_wpcli(_prefixes(cfg), cfg.float("inventory", "timeout", 60))
    for e in errors:
        warn(e)
    if extra:
        rows = []
        for c in extra:
            d = {"site": c.site, "name": c.name if c.type == "package" else c.slug, "version": c.version,
                 "source": c.source,
                 "confidence": c.confidence}
            if c.type == "package":
                d["ecosystem"] = c.ecosystem
            if c.evidence:
                d["evidence"] = c.evidence
            rows.append(d)
        sites = sites + [{"site": "-", "source": "packages",
                          "packages": [r for r, c in zip(rows, extra) if c.type == "package"],
                          "apps": [r for r, c in zip(rows, extra) if c.type == "app"]}]
    text = json.dumps({"sites": sites}, indent=2, sort_keys=True) + "\n"
    if args.output:
        with open(args.output, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        out.write("%d site(s) into %s\n" % (len(sites), args.output))
    else:
        out.write(text)
    if not sites:
        return EXIT_ERROR
    return EXIT_ALERT if errors else EXIT_OK


def run(args, parser):
    cmd = getattr(args, "vpatch_command", None)
    table = {"inventory": cmd_inventory, "update": cmd_update, "check": cmd_check, "rules": cmd_rules,
             "apply": cmd_apply, "status": cmd_status, "expire": cmd_expire}
    if cmd not in table:
        parser.print_help()
        return EXIT_ERROR
    out = sys.stdout
    if getattr(args, "output", None) and cmd == "check":
        out = open(args.output, "w", encoding="utf-8", newline="")
    _color(args, out)

    def warn(msg):
        sys.stderr.write("agentwall: warning: %s\n" % msg)
    try:
        return table[cmd](_cfg(args), args, out, warn)
    finally:
        if out is not sys.stdout:
            out.close()
