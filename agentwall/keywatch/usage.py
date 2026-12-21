# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Usage and cost: exported files, the admin usage APIs, local state and alarms.

Sources
  - files exported from the provider consoles (CSV) or saved API responses
    (JSON): OpenAI organization usage and costs pages, Anthropic
    usage_report and cost_report pages, Google Cloud billing CSV rows for
    Gemini and Vertex AI;
  - optionally the admin APIs themselves, when an admin key is configured:
      OpenAI    GET /v1/organization/usage/completions, GET /v1/organization/costs
      Anthropic GET /v1/organizations/usage_report/messages,
                GET /v1/organizations/cost_report
    Google has no per-key usage API for Gemini keys: use the billing export.

Every row is normalised to (provider, day, hour, key, project, model, kind,
source) with requests, input and output tokens and cost in USD, and kept in
a small sqlite file, so a cron job sees the last weeks without asking the
provider again. Importing the same file twice replaces its rows.

Alarms (each a finding with a level, like host): daily and monthly budgets,
spend spikes against the median of the previous days, use at quiet hours,
keys, projects and workspaces never seen before, new models, use of keys
marked as retired, and sudden token volume on one key.
"""

import csv
import fnmatch
import io
import json
import os
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS usage (
  provider TEXT NOT NULL, day TEXT NOT NULL, hour INTEGER NOT NULL, key TEXT NOT NULL, project TEXT NOT NULL,
  model TEXT NOT NULL, kind TEXT NOT NULL, source TEXT NOT NULL,
  requests REAL, input REAL, output REAL, cost REAL,
  PRIMARY KEY (provider, day, hour, key, project, model, kind, source));
CREATE TABLE IF NOT EXISTS alerted (fingerprint TEXT PRIMARY KEY, ts REAL NOT NULL);
"""
POINTS = {"high": 90, "medium": 60, "low": 30}
ANTHROPIC_VERSION = "2023-06-01"


def _day(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d")


def parse_time(v):
    """Seconds since the epoch from unix seconds, an ISO date or date-time, or None."""
    if v is None:
        return None
    if isinstance(v, (int, float)):
        return float(v)
    s = str(v).strip()
    if not s:
        return None
    if s.replace(".", "", 1).isdigit():
        f = float(s)
        return f / 1000.0 if f > 1e11 else f
    s = s.replace("Z", "+00:00")
    if " " in s and "T" not in s:
        s = s.replace(" ", "T", 1)
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M%z", "%Y-%m-%dT%H:%M:%S.%f",
                "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M", "%Y-%m-%d", "%Y/%m/%d", "%d/%m/%Y", "%b %d, %Y"):
        try:
            dt = datetime.strptime(s, fmt)
        except ValueError:
            continue
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    return None


def _num(v):
    if v is None or v == "":
        return None
    if isinstance(v, (int, float)):
        return float(v)
    s = str(v).strip().replace("$", "").replace(",", "").replace("USD", "").strip()
    if s in ("", "-"):
        return None
    try:
        return float(s)
    except ValueError:
        return None


def row(provider, t, hourly, kind, source, key=None, project=None, model=None, requests=None, input=None,
        output=None, cost=None):
    dt = datetime.fromtimestamp(t, timezone.utc)
    return {"provider": provider, "day": dt.strftime("%Y-%m-%d"), "hour": dt.hour if hourly else -1,
            "key": key or "", "project": project or "", "model": model or "", "kind": kind, "source": source,
            "requests": requests, "input": input, "output": output, "cost": cost}


# --- API response shapes ------------------------------------------------------

def from_openai_page(page, source):
    out = []
    for b in page.get("data") or []:
        st, en = b.get("start_time"), b.get("end_time")
        if st is None:
            continue
        hourly = en is not None and (en - st) < 86400
        for r in b.get("results") or []:
            obj = r.get("object", "")
            if "costs" in obj or "amount" in r:
                amt = r.get("amount") or {}
                cur = (amt.get("currency") or "usd").lower()
                if cur != "usd":
                    continue
                out.append(row("openai", st, hourly, "cost", source, r.get("api_key_id"), r.get("project_id"),
                               r.get("model") or r.get("line_item"), cost=_num(amt.get("value"))))
            else:
                out.append(row("openai", st, hourly, "usage", source, r.get("api_key_id"), r.get("project_id"),
                               r.get("model"), requests=_num(r.get("num_model_requests")),
                               input=_num(r.get("input_tokens")), output=_num(r.get("output_tokens"))))
    return out


def from_anthropic_page(page, source):
    out = []
    for b in page.get("data") or []:
        st, en = parse_time(b.get("starting_at")), parse_time(b.get("ending_at"))
        if st is None:
            continue
        hourly = en is not None and (en - st) < 86400
        for r in b.get("results") or []:
            ws = r.get("workspace_id") or ("default" if "workspace_id" in r else None)
            if "amount" in r:
                if (r.get("currency") or "USD").upper() != "USD":
                    continue
                cents = _num(r.get("amount"))
                out.append(row("anthropic", st, hourly, "cost", source, None, ws,
                               r.get("model") or r.get("description"),
                               cost=None if cents is None else cents / 100.0))
            else:
                cc = r.get("cache_creation") or {}
                inp = sum(_num(x) or 0 for x in (r.get("uncached_input_tokens"), r.get("cache_read_input_tokens"),
                                                 cc.get("ephemeral_1h_input_tokens"),
                                                 cc.get("ephemeral_5m_input_tokens")))
                out.append(row("anthropic", st, hourly, "usage", source, r.get("api_key_id"), ws, r.get("model"),
                               input=inp, output=_num(r.get("output_tokens"))))
    return out


def from_json(obj, source):
    pages = obj if isinstance(obj, list) else obj.get("pages", [obj]) if isinstance(obj, dict) else []
    out = []
    for p in pages:
        if not isinstance(p, dict):
            continue
        data = p.get("data") or []
        if p.get("object") == "page" or (data and isinstance(data[0], dict) and "start_time" in data[0]):
            out.extend(from_openai_page(p, source))
        elif data and isinstance(data[0], dict) and "starting_at" in data[0]:
            out.extend(from_anthropic_page(p, source))
    return out


# --- CSV exports ----------------------------------------------------------------

def _col(header, names):
    low = {h.strip().lower().replace(" ", "_"): h for h in header}
    for n in names:
        n2 = n.replace(" ", "_")
        if n2 in low:
            return low[n2]
    return None


def guess_provider(header):
    h = " ".join(x.lower() for x in header)
    if "service description" in h or "service_description" in h or "sku" in h:
        return "google"
    if "workspace" in h or "usage_date_utc" in h or "uncached_input_tokens" in h:
        return "anthropic"
    if "num_model_requests" in h or "project_id" in h or "amount_value" in h:
        return "openai"
    return None


def from_csv(text, source, columns, provider=None):
    rd = csv.DictReader(io.StringIO(text))
    header = rd.fieldnames or []
    prov = provider or guess_provider(header)
    c = {k: _col(header, v) for k, v in columns.items() if k != "google_services"}
    if not c.get("time"):
        raise ValueError("%s: no date column (looked for %s)" % (source, ", ".join(columns.get("time", []))))
    google_words = columns.get("google_services") or ["gemini", "generative", "vertex"]
    tt = _col(header, ["token_type"])
    tok = _col(header, ["usage", "tokens", "token_count"]) if tt else None
    out = []
    for r in rd:
        t = parse_time(r.get(c["time"]))
        if t is None:
            continue
        p = (r.get(c["provider"]) or "").strip().lower() if c.get("provider") else prov
        if not p:
            raise ValueError("%s: cannot tell the provider; pass --provider" % source)
        if p == "google":
            text_s = " ".join((r.get(c[k]) or "") for k in ("service", "sku") if c.get(k)).lower()
            if text_s and not any(w in text_s for w in google_words):
                continue
        hour = c.get("hour") and r.get(c["hour"])
        hourly = False
        if hour not in (None, "") and str(hour).strip().isdigit():
            t += int(hour) * 3600
            hourly = True
        get = lambda k: r.get(c[k]) if c.get(k) else None  # noqa: E731
        cost = _num(get("cost"))
        cur = (get("currency") or "usd").strip().lower()
        if cost is not None and cur not in ("usd", "$", ""):
            cost = None
        inp, outp = _num(get("input")), _num(get("output"))
        if tt and tok:
            n = _num(r.get(tok)) or 0
            if "output" in (r.get(tt) or "").lower():
                outp = (outp or 0) + n
            else:
                inp = (inp or 0) + n
        kind = "cost" if cost is not None and inp is None and outp is None and get("requests") is None else "usage"
        out.append((t, hourly, row(p, t, hourly, kind, source, get("key"), get("project"), get("model"),
                                   requests=_num(get("requests")), input=inp, output=outp, cost=cost)))
    # rows with a time of day other than midnight make the whole file hourly
    if any(t % 86400 for t, _, _ in out):
        for t, hourly, r in out:
            r["hour"] = datetime.fromtimestamp(t, timezone.utc).hour
    return [r for _, _, r in out]


def load_file(path, columns, provider=None):
    with open(path, encoding="utf-8-sig", errors="replace") as f:
        text = f.read()
    src = "file:" + os.path.basename(path)
    if text.lstrip().startswith(("{", "[")):
        try:
            obj = json.loads(text)
        except ValueError as e:
            raise ValueError("%s: not valid JSON: %s" % (path, e))
        rows = from_json(obj, src)
        if provider:
            for r in rows:
                r["provider"] = provider
        return rows
    return from_csv(text, src, columns, provider)


# --- admin API polling -------------------------------------------------------------

def _open(req, timeout):
    return urllib.request.urlopen(req, timeout=timeout)


class Poller:
    """Reads the official usage and cost endpoints with an admin key. Read-only GETs."""

    def __init__(self, cfg, opener=None, now=None):
        self.cfg = cfg
        self.opener = opener or _open
        self.now = now or time.time()
        self.requests = 0

    def _get(self, url, headers):
        req = urllib.request.Request(url, method="GET")
        for k, v in headers.items():
            req.add_header(k, v)
        req.add_header("User-Agent", "agentwall-keywatch")
        req.add_header("Accept", "application/json")
        self.requests += 1
        try:
            r = self.opener(req, self.cfg.timeout)
            try:
                data = r.read(20 * 1024 * 1024)
            finally:
                r.close()
        except urllib.error.HTTPError as e:
            code = e.code
            try:
                e.close()
            except Exception:
                pass
            raise ValueError("HTTP %d from %s" % (code, urllib.parse.urlsplit(url).path))
        except (urllib.error.URLError, OSError) as e:
            raise ValueError("%s from %s" % (type(e).__name__, urllib.parse.urlsplit(url).netloc))
        try:
            return json.loads(data.decode("utf-8"))
        except ValueError:
            raise ValueError("not JSON from %s" % urllib.parse.urlsplit(url).path)

    def _pages(self, base, params, headers, parse, source):
        rows = []
        page = None
        for _ in range(self.cfg.max_pages):
            q = list(params)
            if page:
                q.append(("page", page))
            obj = self._get(base + "?" + urllib.parse.urlencode(q), headers)
            rows.extend(parse(obj, source))
            if not obj.get("has_more") or not obj.get("next_page"):
                break
            page = obj["next_page"]
        return rows

    def openai(self, key):
        h = {"Authorization": "Bearer " + key}
        base = self.cfg.base_url("openai")
        end = int(self.now // 86400 * 86400 + 86400)
        start = end - self.cfg.days * 86400
        hstart = end - self.cfg.hourly_days * 86400
        groups = [("group_by", g) for g in ("api_key_id", "project_id", "model")]
        rows = self._pages(base + "/v1/organization/usage/completions",
                           [("start_time", start), ("end_time", end), ("bucket_width", "1d"),
                            ("limit", 31)] + groups, h, from_openai_page, "api")
        if self.cfg.hourly_days > 0:
            rows += self._pages(base + "/v1/organization/usage/completions",
                                [("start_time", hstart), ("end_time", end), ("bucket_width", "1h"),
                                 ("limit", 168)] + groups, h, from_openai_page, "api")
        rows += self._pages(base + "/v1/organization/costs",
                            [("start_time", start), ("end_time", end), ("bucket_width", "1d"), ("limit", 180),
                             ("group_by", "project_id"), ("group_by", "api_key_id")], h, from_openai_page, "api")
        return rows

    def anthropic(self, key):
        h = {"x-api-key": key, "anthropic-version": ANTHROPIC_VERSION}
        base = self.cfg.base_url("anthropic")
        end = int(self.now // 86400 * 86400 + 86400)
        start = end - self.cfg.days * 86400
        hstart = end - self.cfg.hourly_days * 86400
        iso = lambda t: datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")  # noqa: E731
        groups = [("group_by[]", g) for g in ("api_key_id", "workspace_id", "model")]
        rows = self._pages(base + "/v1/organizations/usage_report/messages",
                           [("starting_at", iso(start)), ("ending_at", iso(end)), ("bucket_width", "1d"),
                            ("limit", 31)] + groups, h, from_anthropic_page, "api")
        if self.cfg.hourly_days > 0:
            rows += self._pages(base + "/v1/organizations/usage_report/messages",
                                [("starting_at", iso(hstart)), ("ending_at", iso(end)), ("bucket_width", "1h"),
                                 ("limit", 168)] + groups, h, from_anthropic_page, "api")
        rows += self._pages(base + "/v1/organizations/cost_report",
                            [("starting_at", iso(start)), ("ending_at", iso(end)), ("limit", 31),
                             ("group_by[]", "workspace_id"), ("group_by[]", "description")], h,
                            from_anthropic_page, "api")
        return rows


# --- state ---------------------------------------------------------------------------

class State:
    def __init__(self, path):
        self.path = os.path.expanduser(path) if path not in (None, "", ":memory:") else ":memory:"
        if self.path != ":memory:":
            d = os.path.dirname(self.path)
            if d:
                os.makedirs(d, exist_ok=True)
        self.db = sqlite3.connect(self.path)
        self.db.executescript(SCHEMA)

    def close(self):
        self.db.close()

    def add(self, rows):
        cols = ("provider", "day", "hour", "key", "project", "model", "kind", "source", "requests", "input",
                "output", "cost")
        with self.db:
            self.db.executemany("INSERT OR REPLACE INTO usage (%s) VALUES (%s)" % (",".join(cols),
                                                                                 ",".join("?" * len(cols))),
                                [tuple(r[c] for c in cols) for r in rows])
        return len(rows)

    def prune(self, keep_days, today):
        cut = (datetime.strptime(today, "%Y-%m-%d") - timedelta(days=keep_days)).strftime("%Y-%m-%d")
        with self.db:
            self.db.execute("DELETE FROM usage WHERE day < ?", (cut,))

    def rows(self):
        cur = self.db.execute("SELECT provider, day, hour, key, project, model, kind, source, requests, input, "
                              "output, cost FROM usage")
        names = [d[0] for d in cur.description]
        return [dict(zip(names, r)) for r in cur]

    def alerted(self, fp):
        return self.db.execute("SELECT 1 FROM alerted WHERE fingerprint = ?", (fp,)).fetchone() is not None

    def mark_alerted(self, fps, now=None):
        with self.db:
            self.db.executemany("INSERT OR REPLACE INTO alerted (fingerprint, ts) VALUES (?, ?)",
                                [(fp, now or time.time()) for fp in fps])


# --- alarms ------------------------------------------------------------------------------

def _median(xs):
    xs = sorted(xs)
    if not xs:
        return 0.0
    n = len(xs)
    return xs[n // 2] if n % 2 else (xs[n // 2 - 1] + xs[n // 2]) / 2.0


def _days_back(day, n):
    d = datetime.strptime(day, "%Y-%m-%d")
    return [(d - timedelta(days=i)).strftime("%Y-%m-%d") for i in range(1, n + 1)]


def _tokens(r):
    return (r["input"] or 0) + (r["output"] or 0)


class View:
    """The stored rows, one source per provider, day and kind, daily rows before hourly."""

    def __init__(self, rows):
        groups = {}
        for r in rows:
            groups.setdefault((r["provider"], r["day"], r["kind"]), []).append(r)
        self.daily = []        # rows used for daily totals
        self.hourly = []
        for (p, d, k), rs in groups.items():
            by_src = {}
            for r in rs:
                by_src.setdefault(r["source"], []).append(r)

            def weight(item):
                src, xs = item
                return (src == "api", sum((x["cost"] or 0) + _tokens(x) for x in xs))
            src, xs = max(by_src.items(), key=weight)
            daily = [x for x in xs if x["hour"] < 0]
            hourly = [x for x in xs if x["hour"] >= 0]
            self.daily.extend(daily or hourly)
            self.hourly.extend(hourly)
        self.providers = sorted({r["provider"] for r in rows})

    def total(self, provider, day, field, key=None, kind=None):
        s = 0.0
        found = False
        for r in self.daily:
            if r["day"] != day or (provider and r["provider"] != provider) or (key is not None and r["key"] != key):
                continue
            if kind and r["kind"] != kind:
                continue
            v = _tokens(r) if field == "tokens" else r[field]
            if v is not None:
                s += v
                found = True
        return s if found else None


def _finding(kind, level, detail, fp, **fields):
    f = {"kind": kind, "type": "keywatch-" + kind, "level": level, "score": POINTS[level], "key": fp,
         "signals": [{"name": kind, "points": POINTS[level], "detail": detail}]}
    f.update({k: v for k, v in fields.items() if v not in (None, "")})
    return f


def _match_any(value, patterns):
    return any(fnmatch.fnmatchcase(value, p) for p in patterns)


def alarms(rows, cfg, today):
    """Findings for the recent days (cfg.lookback_days up to today, a YYYY-MM-DD string)."""
    v = View(rows)
    recent = [today] + _days_back(today, max(0, cfg.lookback_days - 1))
    recent_set = set(recent)
    out = []
    targets = [None] + v.providers

    # budgets
    for p in targets:
        label = p or "all providers"
        for d in recent:
            budget = cfg.budget_for("daily", p)
            cost = v.total(p, d, "cost")
            if budget and cost is not None:
                if cost > budget:
                    out.append(_finding("spend", "high", "%s spent $%.2f on %s, daily budget $%.2f" % (
                        label, cost, d, budget), "spend:daily:%s:%s" % (p, d), provider=p, day=d, cost=round(cost, 4),
                        budget=budget))
                elif cost > budget * cfg.warn_ratio:
                    out.append(_finding("spend", "medium", "%s spent $%.2f on %s, %.0f%% of the daily budget $%.2f"
                                        % (label, cost, d, 100 * cost / budget, budget),
                                        "spend:daily-warn:%s:%s" % (p, d), provider=p, day=d, cost=round(cost, 4),
                                        budget=budget))
        budget = cfg.budget_for("monthly", p)
        if budget:
            month = today[:7]
            days = sorted({r["day"] for r in v.daily if r["day"].startswith(month) and r["day"] <= today})
            costs = [c for c in (v.total(p, d, "cost") for d in days) if c is not None]
            if costs:
                mtd = sum(costs)
                if mtd > budget:
                    out.append(_finding("spend", "high", "%s spent $%.2f in %s so far, monthly budget $%.2f" % (
                        label, mtd, month, budget), "spend:monthly:%s:%s" % (p, month), provider=p, month=month,
                        cost=round(mtd, 4), budget=budget))
                elif mtd > budget * cfg.warn_ratio:
                    out.append(_finding("spend", "medium", "%s spent $%.2f in %s so far, %.0f%% of the monthly "
                                        "budget $%.2f" % (label, mtd, month, 100 * mtd / budget, budget),
                                        "spend:monthly-warn:%s:%s" % (p, month), provider=p, month=month,
                                        cost=round(mtd, 4), budget=budget))

    # spikes per provider: cost when known, tokens otherwise
    for p in v.providers:
        for d in recent:
            for field, minimum, unit in (("cost", cfg.spike_min_cost, "$"), ("tokens", cfg.spike_min_tokens, "")):
                cur = v.total(p, d, field)
                if cur is None:
                    continue
                hist = [v.total(p, x, field) for x in _days_back(d, cfg.spike_days)]
                if sum(1 for h in hist if h) < cfg.spike_min_days:
                    break
                med = _median([h or 0.0 for h in hist])
                if cur >= minimum and cur > cfg.spike_factor * max(med, 1e-9):
                    lv = "high" if cur > 2 * cfg.spike_factor * max(med, 1e-9) else "medium"
                    what = ("$%.2f" % cur) if field == "cost" else ("%d tokens" % cur)
                    out.append(_finding("spike", lv, "%s on %s: %s, %.1fx the median of the previous %d days (%s)"
                                        % (p, d, what, cur / max(med, 1e-9), cfg.spike_days,
                                           ("$%.2f" % med) if field == "cost" else "%d" % med),
                                        "spike:%s:%s:%s" % (p, field, d), provider=p, day=d, metric=field,
                                        value=round(cur, 4), median=round(med, 4)))
                break       # cost decides when there is cost

    usage_daily = [r for r in v.daily if r["kind"] == "usage"]
    all_usage = [r for r in rows if r["kind"] == "usage" or r["key"] or r["project"]]

    # sudden token volume per key
    keys = sorted({(r["provider"], r["key"]) for r in usage_daily if r["key"] and r["day"] in recent_set})
    for p, k in keys:
        for d in recent:
            cur = v.total(p, d, "tokens", key=k, kind="usage")
            if not cur:
                continue
            hist = [v.total(p, x, "tokens", key=k, kind="usage") for x in _days_back(d, cfg.spike_days)]
            if sum(1 for h in hist if h) < cfg.spike_min_days:
                continue
            med = _median([h or 0.0 for h in hist])
            if cur >= cfg.token_min and cur > cfg.token_factor * max(med, 1.0):
                out.append(_finding("tokens", "medium", "key %s (%s) used %d tokens on %s, %.1fx its median of %d"
                                    % (k, p, cur, d, cur / max(med, 1.0), med), "tokens:%s:%s:%s" % (p, k, d),
                                    provider=p, api_key=k, day=d, value=cur, median=med))

    # retired keys
    for r in sorted(all_usage, key=lambda r: (r["day"], r["key"])):
        if r["key"] in cfg.retired_keys and r["day"] in recent_set and ((r["requests"] or 0) + _tokens(r) +
                                                                         (r["cost"] or 0)) > 0:
            fp = "retired:%s:%s:%s" % (r["provider"], r["key"], r["day"])
            if not any(f["key"] == fp for f in out):
                out.append(_finding("retired-key", "high", "key %s (%s), marked as retired, was used on %s" % (
                    r["key"], r["provider"], r["day"]), fp, provider=r["provider"], api_key=r["key"], day=r["day"]))

    # never seen before: keys, projects/workspaces, models
    first = {}
    oldest = {}
    for r in all_usage:
        oldest[r["provider"]] = min(oldest.get(r["provider"], r["day"]), r["day"])
        for what in ("key", "project", "model"):
            val = r[what]
            if val and (what != "model" or r["kind"] == "usage"):
                k2 = (r["provider"], what, val)
                first[k2] = min(first.get(k2, r["day"]), r["day"])
    earliest_recent = min(recent)
    for (p, what, val), d in sorted(first.items()):
        seen_before = d < earliest_recent
        history = oldest.get(p, d) < earliest_recent
        if what == "key":
            if val in cfg.retired_keys:
                continue
            if cfg.known_keys:
                if val not in cfg.known_keys and _used_recently(all_usage, p, "key", val, recent_set):
                    out.append(_finding("new-key", "medium", "key %s (%s) is not in known_keys; used on %s"
                                        % (val, p, _last_day(all_usage, p, "key", val)), "new-key:%s:%s" % (p, val),
                                        provider=p, api_key=val))
            elif cfg.learn and not seen_before and history:
                out.append(_finding("new-key", "medium", "key %s (%s) first used on %s, never seen before" % (
                    val, p, d), "new-key:%s:%s" % (p, val), provider=p, api_key=val, day=d))
        elif what == "project":
            if cfg.known_projects:
                if val not in cfg.known_projects and _used_recently(all_usage, p, "project", val, recent_set):
                    out.append(_finding("new-key", "medium", "project or workspace %s (%s) is not in known_projects"
                                        % (val, p), "new-project:%s:%s" % (p, val), provider=p, project=val))
            elif cfg.learn and not seen_before and history:
                out.append(_finding("new-key", "medium", "project or workspace %s (%s) first used on %s, never seen "
                                    "before" % (val, p, d), "new-project:%s:%s" % (p, val), provider=p, project=val,
                                    day=d))
        else:
            if cfg.allowed_models:
                if not _match_any(val, cfg.allowed_models) and _used_recently(all_usage, p, "model", val, recent_set):
                    out.append(_finding("new-model", "medium", "model %s (%s) is not in allowed_models" % (val, p),
                                        "model:%s:%s" % (p, val), provider=p, model=val))
            elif cfg.learn and not seen_before and history:
                out.append(_finding("new-model", "low", "model %s (%s) first used on %s" % (val, p, d),
                                    "model:%s:%s" % (p, val), provider=p, model=val, day=d))

    # quiet hours
    if cfg.quiet_hours:
        per = {}
        for r in v.hourly:
            if r["kind"] != "usage" or r["day"] not in recent_set:
                continue
            local = (r["hour"] * 60 + cfg.utc_offset) // 60 % 24
            if local not in cfg.quiet_hours:
                continue
            k = (r["provider"], r["key"] or r["project"] or "-", r["day"])
            a = per.setdefault(k, {"requests": 0.0, "tokens": 0.0, "hours": set(), "has_requests": False})
            if r["requests"] is not None:
                a["requests"] += r["requests"]
                a["has_requests"] = True
            a["tokens"] += _tokens(r)
            a["hours"].add(local)
        for (p, k, d), a in sorted(per.items()):
            hit = a["requests"] >= cfg.quiet_min_requests if a["has_requests"] else \
                a["tokens"] >= cfg.quiet_min_requests * 1000
            if hit:
                what = ("%d requests" % a["requests"]) if a["has_requests"] else ("%d tokens" % a["tokens"])
                out.append(_finding("odd-hours", "medium", "%s (%s) used at quiet hours on %s: %s, local hours %s" % (
                    k, p, d, what, ",".join(str(h) for h in sorted(a["hours"]))), "odd-hours:%s:%s:%s" % (p, k, d),
                    provider=p, api_key=k, day=d))
    return out


def _used_recently(rows, p, what, val, recent):
    return any(r["provider"] == p and r[what] == val and r["day"] in recent for r in rows)


def _last_day(rows, p, what, val):
    return max((r["day"] for r in rows if r["provider"] == p and r[what] == val), default="?")


def today_utc(now=None):
    return _day(now if now is not None else time.time())
