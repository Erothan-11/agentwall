# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""keywatch: detectors per provider, placeholders and context, redaction in
every output, inline allow, baseline, SARIF, git history and staged
changes, image tars, logs, --verify-own with mocked HTTP, usage files and
admin APIs with mocked HTTP, alarms and the command line.

Key-shaped strings are built here at run time from pieces and random
characters; no file in the repository holds one.
"""

import contextlib
import gzip
import io
import json
import os
import random
import shutil
import string
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock

from helpers import ROOT

import make_keywatch_sample as sample
from agentwall import cli, events
from agentwall.keywatch import detectors, logs, output, scan, usage, verify
from agentwall.keywatch.config import Config
from agentwall.keywatch.detectors import Detector, Signatures

EX = os.path.join(ROOT, "examples")
SIGS = Signatures()
ALNUM = string.ascii_letters + string.digits
HEX = "0123456789abcdef"
URLSAFE = ALNUM + "_-"
B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"


def rs(rnd, n, alphabet=ALNUM):
    return "".join(rnd.choice(alphabet) for _ in range(n))


def make_keys(seed=1):
    """One random value per provider shape, assembled from pieces."""
    r = random.Random(seed)
    marker = "T3Blbk" + "FJ"
    return {
        "openai": "sk-" + "proj-" + rs(r, 74, URLSAFE) + marker + rs(r, 74, URLSAFE),
        "openai-admin": "sk-" + "admin-" + rs(r, 58, URLSAFE) + marker + rs(r, 58, URLSAFE),
        "openai-svc": "sk-" + "svcacct-" + rs(r, 58, URLSAFE) + marker + rs(r, 58, URLSAFE),
        "anthropic": "sk-" + "ant-" + "api03-" + rs(r, 93, URLSAFE) + "A" + "A",
        "anthropic-admin": "sk-" + "ant-" + "admin01-" + rs(r, 93, URLSAFE) + "A" + "A",
        "groq": "gs" + "k_" + rs(r, 52),
        "xai": "xa" + "i-" + rs(r, 80),
        "openrouter": "sk-" + "or-" + "v1-" + rs(r, 64, HEX),
        "huggingface": "h" + "f_" + rs(r, 34),
        "hf-org": "api" + "_org_" + rs(r, 34),
        "replicate": "r" + "8_" + rs(r, 37),
        "together": "tg" + "p_v1_" + rs(r, 43, URLSAFE),
        "perplexity": "pp" + "lx-" + rs(r, 48),
        "google": "AI" + "za" + rs(r, 35, URLSAFE),
        "mistral": rs(r, 29) + "aZ9",
        "cohere": rs(r, 37) + "bQ7",
        "deepseek": "sk-" + rs(r, 32, HEX),
        "azure": rs(r, 32, HEX),
        "bedrock": "AB" + "SK" + rs(r, 130, ALNUM + "+/"),
        "aws": "AK" + "IA" + rs(r, 16, B32),
    }


KEYS = make_keys()


def env_text(keys=KEYS):
    return "\n".join([
        "OPENAI_API_KEY=" + keys["openai"],
        "OPENAI_ADMIN_KEY=" + keys["openai-admin"],
        "svc = '%s'" % keys["openai-svc"],
        'anthropic_key: "%s"' % keys["anthropic"],
        "ANTHROPIC_ADMIN_KEY=" + keys["anthropic-admin"],
        "GROQ=" + keys["groq"],
        "XAI=" + keys["xai"],
        "router=" + keys["openrouter"],
        "HF_TOKEN=" + keys["huggingface"],
        "HF_ORG=" + keys["hf-org"],
        "REPLICATE_API_TOKEN=" + keys["replicate"],
        "TOGETHER_API_KEY=" + keys["together"],
        "PPLX=" + keys["perplexity"],
        "GEMINI_API_KEY=" + keys["google"],
        "MISTRAL_API_KEY=" + keys["mistral"],
        "CO_API_KEY=" + keys["cohere"],
        "DEEPSEEK_API_KEY=" + keys["deepseek"],
        "AZURE_OPENAI_ENDPOINT=https://example-res.openai.azure.com/",
        "AZURE_OPENAI_API_KEY=" + keys["azure"],
        "AWS_BEARER_TOKEN_BEDROCK=" + keys["bedrock"],
        "# bedrock client",
        "aws_access_key_id = " + keys["aws"],
    ]) + "\n"


def assert_no_key(test, text, keys=KEYS):
    for name, k in keys.items():
        test.assertNotIn(k, text, name)
        test.assertNotIn(k[len(k) // 3: len(k) // 3 + 12], text, name)


def run_cli(*argv, stdin=None):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(list(argv))
    return code, out.getvalue(), err.getvalue()


class TempDir(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="aw-kw-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.state = os.path.join(self.tmp, "state.sqlite")

    def path(self, *p):
        return os.path.join(self.tmp, *p)

    def write(self, rel, text):
        p = self.path(*rel.split("/"))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb" if isinstance(text, bytes) else "w",
                  **({} if isinstance(text, bytes) else {"encoding": "utf-8", "newline": "\n"})) as f:
            f.write(text)
        return p


class TestSamples(unittest.TestCase):
    def test_samples_are_current(self):
        for name, fn in sample.FILES.items():
            with open(os.path.join(EX, name), encoding="utf-8") as f:
                self.assertEqual(f.read(), fn(), "%s is stale: run python tests/make_keywatch_sample.py" % name)

    def test_repository_files_hold_no_key_shapes(self):
        det = Detector(SIGS)
        for d in ("examples", "signatures", "docs"):
            base = os.path.join(ROOT, d)
            for root, _, files in os.walk(base):
                for n in files:
                    if n.startswith(("keywatch", "keywatch.md")) or "keywatch" in root:
                        p = os.path.join(root, n)
                        with open(p, encoding="utf-8", errors="replace") as f:
                            hits = det.scan_lines(f.read().splitlines())
                        self.assertEqual([], [(h["rule"], h["line"]) for h in hits], p)


class TestDetectors(unittest.TestCase):
    def setUp(self):
        self.det = Detector(SIGS)

    def test_every_provider(self):
        hits = self.det.scan_lines(env_text().splitlines())
        by_rule = {}
        for h in hits:
            by_rule.setdefault(h["rule"], []).append(h)
        for rule in ("openai", "anthropic", "groq", "xai", "openrouter", "huggingface", "replicate", "together",
                     "perplexity", "google-ai", "mistral", "cohere", "deepseek", "azure-openai", "bedrock-api-key",
                     "aws-bedrock-access-key"):
            self.assertIn(rule, by_rule, rule)
        self.assertEqual(3, len(by_rule["openai"]))
        kinds = {h["what_kind"] for h in by_rule["openai"]}
        self.assertEqual({"project key", "admin key", "service account key"}, kinds)
        self.assertEqual({"API key", "admin key"}, {h["what_kind"] for h in by_rule["anthropic"]})
        self.assertEqual({"user access token", "organization token"}, {h["what_kind"] for h in by_rule["huggingface"]})
        self.assertEqual("example-res.openai.azure.com", by_rule["azure-openai"][0]["endpoint"])
        self.assertEqual(len(hits), 20)
        assert_no_key(self, json.dumps(hits))

    def test_redacted_form(self):
        k = KEYS["anthropic"]
        h = self.det.scan_lines(["x=" + k])[0]
        self.assertEqual("sk-ant-api03-..." + k[-4:], h["redacted"])
        self.assertEqual(detectors.digest(k), h["digest"])
        self.assertTrue(h["digest"].startswith("sha256:") and len(h["digest"]) == 23)
        self.assertEqual("x=<Anthropic sk-ant-api03-...%s>" % k[-4:], h["preview"])
        m = self.det.scan_lines(["MISTRAL_API_KEY=" + KEYS["mistral"]])[0]
        self.assertEqual("..." + KEYS["mistral"][-4:], m["redacted"])

    def test_placeholders_and_low_entropy(self):
        lines = ["OPENAI_API_KEY=sk-proj-" + "x" * 160,
                 "GROQ_API_KEY=gs" + "k_" + "your_groq_key_here".replace("_", "") + "a" * 34,
                 "HF_TOKEN=h" + "f_" + "exampleexampleexampleexampleexampl",
                 "MISTRAL_API_KEY=" + "abcdABCD1234" * 2 + "abcdABCD",
                 "deepseek: sk-" + "0" * 32]
        self.assertEqual([], self.det.scan_lines(lines))

    def test_context_needed_or_lowered(self):
        # a 32-character mixed string with no provider named is nothing
        self.assertEqual([], self.det.scan_lines(["token=" + KEYS["mistral"]]))
        self.assertEqual([], self.det.scan_lines(["secret=" + KEYS["azure"]]))
        # a Google key without AI context is low, with it high
        g = self.det.scan_lines(["MAPS_KEY=" + KEYS["google"]])
        self.assertEqual("low", g[0]["level"])
        self.assertFalse(g[0]["context"])
        g = self.det.scan_lines(["# gemini", "KEY=" + KEYS["google"]])
        self.assertEqual("high", g[0]["level"])
        a = self.det.scan_lines(["aws_access_key_id = " + KEYS["aws"]])
        self.assertEqual("low", a[0]["level"])

    def test_overlap_keeps_the_better_rule(self):
        # an OpenAI key with the marker also fits the unmarked shape: one finding
        hits = self.det.scan_lines([KEYS["openai"]])
        self.assertEqual(["openai"], [h["rule"] for h in hits])

    def test_inline_allow(self):
        hits = self.det.scan_lines(["A=%s  # keywatch:allow" % KEYS["groq"],
                                    "# keywatch:allow-next-line",
                                    "B=" + KEYS["xai"], "C=" + KEYS["replicate"]])
        self.assertEqual([True, True, False], [h["allowed"] for h in hits])

    def test_demo_keys_only_in_demo_mode(self):
        line = "OPENAI_API_KEY=AWFAKE-openai-ZGVtb29wZW5haWtleTAx"
        self.assertEqual([], self.det.scan_lines([line]))
        h = Detector(SIGS, demo=True).scan_lines([line])
        self.assertEqual("openai", h[0]["rule"])
        self.assertTrue(h[0]["demo"])

    def test_other_key_shapes_on_the_line_are_masked(self):
        # the mistral-shaped value fails its context check but must not show in the preview
        other = KEYS["mistral"]
        h = self.det.scan_lines(["%s %s" % (KEYS["groq"], other)])
        self.assertEqual(1, len(h))
        self.assertNotIn(other, h[0]["preview"])

    def test_entropy(self):
        self.assertEqual(0.0, detectors.entropy("aaaa"))
        self.assertAlmostEqual(2.0, detectors.entropy("abcd"))


class TestScanSources(TempDir):
    def setUp(self):
        super().setUp()
        self.det = Detector(SIGS)

    def scanner(self):
        return scan.Scanner(self.det)

    def test_directory_skips_binaries_and_vendored(self):
        self.write("app/.env", env_text())
        self.write("app/node_modules/x/.env", "GROQ=" + KEYS["groq"] + "\n")
        self.write("app/logo.png", b"\x89PNG\x00\x00" + KEYS["groq"].encode())
        sc = self.scanner()
        hits = sc.path(self.path("app"))
        self.assertEqual(20, len(hits))
        self.assertTrue(all(h["path"].endswith(".env") and "node_modules" not in h["path"] for h in hits))
        self.assertEqual(1, sc.stats["binary, skipped"])

    def test_gzip_log_and_batches(self):
        lines = ["line %d" % i for i in range(30)]
        lines[17] = "# mistral"
        lines[18] = "MISTRAL_API_KEY=" + KEYS["mistral"]
        p = self.path("app.log.gz")
        with gzip.open(p, "wt", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        with mock.patch.object(scan, "BATCH", 4), mock.patch.object(scan, "OVERLAP", 2):
            hits = self.scanner().path(p)
        self.assertEqual([19], [h["line"] for h in hits])

    def test_batches_do_not_repeat_or_miss(self):
        lines = ["GROQ=" + KEYS["groq"] if i % 7 == 0 else "x" for i in range(100)]
        p = self.write("big.txt", "\n".join(lines) + "\n")
        with mock.patch.object(scan, "BATCH", 5), mock.patch.object(scan, "OVERLAP", 3):
            hits = self.scanner().path(p)
        self.assertEqual([i + 1 for i in range(100) if i % 7 == 0], [h["line"] for h in hits])

    def _tar_bytes(self, files, gz=False):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz" if gz else "w") as tf:
            for name, data in files.items():
                ti = tarfile.TarInfo(name)
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
        return buf.getvalue()

    def test_container_image_tar(self):
        layer1 = self._tar_bytes({"app/config/.env": ("XAI=" + KEYS["xai"] + "\n").encode(),
                                  "usr/bin/tool": b"\x7fELF\x00\x00"}, gz=True)
        layer2 = self._tar_bytes({"etc/app.yaml": ("groq: " + KEYS["groq"] + "\n").encode(),
                                  "app/config/.wh..env": b""})
        image = self._tar_bytes({"manifest.json": b'[{"Layers": ["blobs/sha256/aa", "bb/layer.tar"]}]',
                                 "blobs/sha256/aa": layer1, "bb/layer.tar": layer2})
        p = self.write("image.tar", image)
        sc = self.scanner()
        hits = sc.path(p)
        self.assertEqual({"xai", "groq"}, {h["rule"] for h in hits})
        paths = sorted(h["path"] for h in hits)
        self.assertTrue(paths[0].endswith("image.tar!bb/layer.tar!etc/app.yaml"), paths)
        self.assertTrue(paths[1].endswith("image.tar!blobs/sha256/aa!app/config/.env"), paths)
        self.assertEqual({"image"}, {h["source"] for h in hits})
        self.assertEqual(2, sc.stats["layers"])

    def test_diff_parser_numbers_and_headers(self):
        diff = ["\x00commit " + "a" * 40 + " 1766300000", "", "    message mentioning nothing",
                "diff --git a/app.env b/app.env", "--- a/app.env", "+++ b/app.env", "@@ -0,0 +1,3 @@",
                "+# mistral settings", "+MISTRAL_API_KEY=" + KEYS["mistral"], "+++ not a header " + KEYS["groq"],
                "diff --git a/gone b/gone", "--- a/gone", "+++ /dev/null", "@@ -1 +0,0 @@", "-GROQ=" + KEYS["groq"]]
        hits = scan.parse_diff(self.det, diff, "git")
        self.assertEqual([("mistral", 2, "app.env"), ("groq", 3, "app.env")],
                         [(h["rule"], h["line"], h["path"]) for h in hits])
        self.assertEqual("a" * 12, hits[0]["commit"])


def _git():
    try:
        subprocess.run(["git", "--version"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
        return True
    except (OSError, subprocess.CalledProcessError):
        return False


@unittest.skipUnless(_git(), "git not installed")
class TestGit(TempDir):
    def git(self, *args):
        base = ["git", "-C", self.repo, "-c", "user.name=test", "-c", "user.email=test@example.com",
                "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", "-c", "init.defaultBranch=main"]
        subprocess.run(base + list(args), stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)

    def setUp(self):
        super().setUp()
        # git must never walk up out of the temporary directory into a real repository
        env = mock.patch.dict(os.environ, {"GIT_CEILING_DIRECTORIES": os.pathsep.join(
            {self.tmp, os.path.realpath(self.tmp)})})
        env.start()
        self.addCleanup(env.stop)
        self.repo = self.path("repo")
        os.makedirs(self.repo)
        self.git("init", "-q")
        self.write("repo/README", "hello\n")
        self.write("repo/settings.py", "DEBUG = True\nGROQ_API_KEY = '%s'\n" % KEYS["groq"])
        self.git("add", ".")
        self.git("commit", "-q", "-m", "first")
        self.write("repo/settings.py", "DEBUG = True\nGROQ_API_KEY = os.environ['GROQ_API_KEY']\n")
        self.git("commit", "-q", "-am", "remove the key")

    def test_history_finds_removed_key(self):
        code, out, _ = run_cli("keywatch", "scan", "--git", "--json", "--no-alert", self.repo)
        self.assertEqual(1, code)
        data = json.loads(out)
        git = [f for f in data["findings"] if f["source"] == "git"]
        self.assertEqual(1, len(git))
        self.assertEqual("settings.py", git[0]["path"])
        self.assertEqual(2, git[0]["line"])
        self.assertEqual(12, len(git[0]["commit"]))
        self.assertEqual([], [f for f in data["findings"] if f["source"] == "file"])
        assert_no_key(self, out)

    def test_staged(self):
        self.write("repo/new.env", "XAI_API_KEY=%s\n" % KEYS["xai"])
        self.git("add", "new.env")
        code, out, _ = run_cli("keywatch", "scan", "--staged", "--json", "--no-alert", self.repo)
        self.assertEqual(1, code)
        data = json.loads(out)
        self.assertEqual([("xai", "new.env", 1, "staged")],
                         [(f["rule"], f["path"], f["line"], f["source"]) for f in data["findings"]])
        assert_no_key(self, out)

    def test_not_a_repository(self):
        # a directory that does not exist: git fails at once, without looking for a repository above it
        code, _, err = run_cli("keywatch", "scan", "--staged", self.path("missing"))
        self.assertEqual(2, code)
        self.assertIn("git failed", err)


class TestScanCli(TempDir):
    def setUp(self):
        super().setUp()
        self.env = self.write("proj/.env", env_text())

    def test_every_output_is_redacted(self):
        ev = self.path("events.jsonl")
        sent = []
        cfgp = self.write("kw.ini", "[alerts]\nwebhook = https://hooks.example.com/x\nlevel = low\n")
        with mock.patch("agentwall.respond.alerts.RespondNotifier.send", lambda self, msg: sent.append(msg)):
            code, out, _ = run_cli("keywatch", "scan", "-c", cfgp, "-v", "--emit", ev, self.path("proj"))
        self.assertEqual(1, code)
        assert_no_key(self, out)
        code, js, _ = run_cli("keywatch", "scan", "--json", "--no-alert", self.path("proj"))
        assert_no_key(self, js)
        self.assertEqual(20, len(json.loads(js)["findings"]))
        code, sarif, _ = run_cli("keywatch", "scan", "--sarif", "--no-alert", self.path("proj"))
        assert_no_key(self, sarif)
        with open(ev, encoding="utf-8") as f:
            evtext = f.read()
        assert_no_key(self, evtext)
        assert_no_key(self, json.dumps(sent, default=str))
        self.assertTrue(sent)
        first = json.loads(evtext.splitlines()[0])
        self.assertEqual("keywatch", first["source"])
        self.assertTrue(first["type"].startswith("keywatch-"))
        self.assertIn(first["type"], events.SCORES)

    def test_sarif_shape(self):
        code, out, _ = run_cli("keywatch", "scan", "--sarif", "--no-alert", self.env)
        s = json.loads(out)
        self.assertEqual("2.1.0", s["version"])
        run = s["runs"][0]
        self.assertEqual("agentwall keywatch", run["tool"]["driver"]["name"])
        ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
        res = run["results"]
        self.assertEqual(20, len(res))
        self.assertTrue(all(r["ruleId"] in ids for r in res))
        self.assertEqual({"error", "warning"}, {r["level"] for r in res})
        loc = res[0]["locations"][0]["physicalLocation"]
        self.assertTrue(loc["artifactLocation"]["uri"].endswith("proj/.env"))
        self.assertNotIn("\\", loc["artifactLocation"]["uri"])
        self.assertIn("keywatch/v1", res[0]["partialFingerprints"])

    def test_baseline(self):
        bl = self.path("baseline.json")
        code, out, _ = run_cli("keywatch", "scan", "--baseline", bl, "--update-baseline", self.env)
        self.assertEqual(0, code)
        with open(bl, encoding="utf-8") as f:
            text = f.read()
        assert_no_key(self, text)
        self.assertEqual(20, len(json.loads(text)["accepted"]))
        code, out, _ = run_cli("keywatch", "scan", "--json", "--no-alert", "--baseline", bl, self.env)
        self.assertEqual(0, code)
        data = json.loads(out)
        self.assertEqual([], data["findings"])
        self.assertEqual(20, data["stats"]["accepted in baseline"])
        # a new key is still reported; moving lines does not change fingerprints
        with open(self.env, "a", encoding="utf-8") as f:
            f.write("NEW=" + make_keys(9)["groq"] + "\n")
        code, out, _ = run_cli("keywatch", "scan", "--json", "--no-alert", "--baseline", bl, self.env)
        self.assertEqual(1, code)
        self.assertEqual(1, len(json.loads(out)["findings"]))

    def test_fail_on_and_low_hidden(self):
        p = self.write("maps.js", "const key = '%s';\n" % KEYS["google"])
        code, out, _ = run_cli("keywatch", "scan", "--no-alert", p)
        self.assertEqual(0, code)
        self.assertIn("1 low finding(s) hidden", out)
        code, _, _ = run_cli("keywatch", "scan", "--no-alert", "--fail-on", "low", p)
        self.assertEqual(1, code)

    def test_stdin_and_missing(self):
        with mock.patch("sys.stdin", io.TextIOWrapper(io.BytesIO(("GROQ=" + KEYS["groq"] + "\n").encode()))):
            code, out, _ = run_cli("keywatch", "scan", "--json", "--no-alert", "-")
        self.assertEqual(1, code)
        self.assertEqual("-", json.loads(out)["findings"][0]["path"])
        code, _, err = run_cli("keywatch", "scan", self.path("nope"))
        self.assertEqual(2, code)

    def test_demo_example(self):
        f = os.path.join(EX, "keywatch-leaks.env")
        code, out, _ = run_cli("keywatch", "scan", "--json", "--no-alert", f)
        self.assertEqual(0, code)
        code, out, _ = run_cli("keywatch", "scan", "--json", "--no-alert", "--demo", f)
        self.assertEqual(1, code)
        data = json.loads(out)
        self.assertEqual(["openai", "anthropic"], [x["rule"] for x in data["findings"]])
        self.assertEqual(1, data["stats"]["allowed inline"])

    def test_rules_and_digest(self):
        code, out, _ = run_cli("keywatch", "rules")
        self.assertEqual(0, code)
        self.assertIn("openrouter", out)
        k = KEYS["groq"]
        with mock.patch("sys.stdin", io.StringIO(k + "\n")):
            code, out, _ = run_cli("keywatch", "digest")
        self.assertEqual(detectors.digest(k), out.strip())
        self.assertNotIn(k, out)


class FakeResponse:
    def __init__(self, status=200, body=b"{}"):
        self.status = status
        self.body = body

    def read(self, n=-1):
        return self.body

    def getcode(self):
        return self.status

    def close(self):
        pass


class TestVerifyOwn(TempDir):
    def test_only_own_keys_are_checked(self):
        own, other = KEYS["anthropic"], KEYS["groq"]
        p = self.write("x.env", "A=%s\nG=%s\nO=%s\n" % (own, other, KEYS["openai"]))
        cfgp = self.write("kw.ini", "[own]\nkeys = %s %s\n" % (detectors.digest(own), detectors.digest(KEYS["openai"])))
        seen = []

        def opener(req, timeout):
            seen.append((req.full_url, dict(req.header_items()), timeout))
            if "anthropic" in req.full_url:
                return FakeResponse(200)
            import urllib.error
            raise urllib.error.HTTPError(req.full_url, 401, "no", {}, None)

        with mock.patch.object(verify, "_default_opener", opener):
            code, out, err = run_cli("keywatch", "scan", "-c", cfgp, "--verify-own", "--json", "--no-alert", p)
        self.assertEqual(2, len(seen))
        urls = sorted(u for u, _, _ in seen)
        self.assertEqual(["https://api.anthropic.com/v1/models?limit=1", "https://api.openai.com/v1/models"], urls)
        hdrs = {u: h for u, h, _ in seen}
        self.assertEqual(own, hdrs["https://api.anthropic.com/v1/models?limit=1"]["X-api-key"])
        assert_no_key(self, out + err)
        data = json.loads(out)
        v = {f["rule"]: (f.get("verified"), f["level"]) for f in data["findings"]}
        self.assertEqual(("valid", "high"), v["anthropic"])
        self.assertEqual(("rejected", "low"), v["openai"])
        self.assertEqual((None, "high"), v["groq"])
        self.assertEqual(2, data["stats"]["verification requests"])

    def test_needs_own_keys(self):
        p = self.write("x.env", "G=%s\n" % KEYS["groq"])
        code, _, err = run_cli("keywatch", "scan", "--verify-own", p)
        self.assertEqual(2, code)
        self.assertIn("[own] keys", err)

    def test_errors_do_not_carry_the_key(self):
        rule = SIGS.by_name["groq"]
        f = {"digest": detectors.digest(KEYS["groq"])}

        def boom(req, timeout):
            raise OSError("connection failed for " + req.get_header("Authorization"))
        v = verify.Verifier([f["digest"]], opener=boom)
        v(rule, KEYS["groq"], f)
        self.assertEqual("error: OSError", f["verified"])

    def test_azure_needs_endpoint(self):
        rule = SIGS.by_name["azure-openai"]
        self.assertIsNone(verify.target(rule, KEYS["azure"], {}))
        m, url, h = verify.target(rule, KEYS["azure"], {"endpoint": "example-res.openai.azure.com"})
        self.assertTrue(url.startswith("https://example-res.openai.azure.com/openai/models?api-version="))
        self.assertEqual(KEYS["azure"], h["api-key"])


class TestLogs(TempDir):
    def test_access_log_and_events(self):
        k = KEYS["groq"]
        log = self.write("access.log", "\n".join([
            '203.0.113.9 - - [21/Dec/2026:10:00:00 +0000] "GET /chat?api_key=%s HTTP/1.1" 200 10 "-" "curl/8"' % k,
            '203.0.113.9 - - [21/Dec/2026:10:05:00 +0000] "GET /chat?api_key=%s HTTP/1.1" 200 10 "-" "curl/8"' % k,
            '198.51.100.4 - - [21/Dec/2026:11:00:00 +0000] "GET / HTTP/1.1" 200 10 "-" "Mozilla/5.0"']) + "\n")
        evs = self.write("events.jsonl", json.dumps(events.make("traps", "form", "198.51.100.20",
                                                                evidence={"fields": {"token": KEYS["xai"]}})) + "\n")
        code, out, _ = run_cli("keywatch", "logs", "--json", "--no-alert", log, evs)
        self.assertEqual(1, code)
        assert_no_key(self, out)
        fs = {f["rule"]: f for f in json.loads(out)["findings"]}
        self.assertEqual(2, fs["groq"]["count"])
        self.assertEqual("203.0.113.9", fs["groq"]["client"])
        self.assertEqual("url", fs["groq"]["where"])
        self.assertEqual("key-in-log", fs["groq"]["kind"])
        self.assertEqual("198.51.100.20", fs["xai"]["client"])
        self.assertEqual("form", fs["xai"]["event"])

    def test_authorization_header(self):
        w = logs.LogWatch(Detector(SIGS))
        w.feed(['proxy: Authorization: Bearer %s' % KEYS["openrouter"]], "debug.log")
        self.assertEqual("header", w.findings()[0]["where"])

    def test_follow(self):
        p = self.write("live.log", "start\n")
        w = logs.LogWatch(Detector(SIGS))
        got = []
        calls = {"n": 0}
        real_sleep = logs.time.sleep

        def sleeper(s):
            calls["n"] += 1
            if calls["n"] == 1:
                with open(p, "a", encoding="utf-8") as f:
                    f.write("GROQ=%s\npartial" % KEYS["groq"])
        with mock.patch.object(logs.time, "sleep", sleeper):
            logs.follow(w, [p], got.extend, interval=0, iterations=3)
        self.assertEqual(["groq"], [f["rule"] for f in got])
        self.assertIs(real_sleep, logs.time.sleep)


def _cfg(text=""):
    return Config(text=text)


def _rows(provider="openai", days=15, cost=2.0, last_cost=None, key="k1", model="m1", last_day="2026-12-21",
          tokens=100000):
    from datetime import datetime, timedelta, timezone
    end = datetime.strptime(last_day, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    out = []
    for i in range(days):
        d = end - timedelta(days=days - 1 - i)
        t = d.timestamp()
        c = last_cost if (last_cost is not None and i == days - 1) else cost
        out.append(usage.row(provider, t, False, "cost", "api", cost=c))
        out.append(usage.row(provider, t, False, "usage", "api", key, "p1", model, requests=100, input=tokens,
                             output=0))
    return out


class TestUsageParsing(unittest.TestCase):
    def test_openai_pages(self):
        with open(os.path.join(EX, "keywatch-openai-usage.json"), encoding="utf-8") as f:
            rows = usage.from_json(json.load(f), "t")
        costs = [r for r in rows if r["kind"] == "cost"]
        use = [r for r in rows if r["kind"] == "usage"]
        self.assertEqual(17, len(costs))
        self.assertEqual(48.5, costs[-1]["cost"])
        self.assertEqual({"key_example01", "key_example99"}, {r["key"] for r in use})
        self.assertTrue(all(r["hour"] == -1 for r in rows))

    def test_anthropic_pages_cents(self):
        with open(os.path.join(EX, "keywatch-anthropic-usage.json"), encoding="utf-8") as f:
            rows = usage.from_json(json.load(f), "t")
        cost = [r for r in rows if r["kind"] == "cost"]
        self.assertEqual(1.5, cost[0]["cost"])
        hourly = [r for r in rows if r["kind"] == "usage"]
        self.assertTrue(all(r["hour"] >= 0 for r in hourly))
        three = [r for r in hourly if r["hour"] == 3][0]
        self.assertEqual(300000, three["input"])
        self.assertEqual("wrkspc_example", three["project"])

    def test_google_csv_filters_services(self):
        rows = usage.load_file(os.path.join(EX, "keywatch-google-billing.csv"), SIGS.columns)
        self.assertEqual(17, len(rows))
        self.assertEqual({"google"}, {r["provider"] for r in rows})
        self.assertEqual({0.5}, {r["cost"] for r in rows})

    def test_csv_aliases_hourly_and_token_types(self):
        text = ("usage_date_utc,model,workspace,api_key,token_type,usage,cost_usd\n"
                "2026-12-21T03:00:00Z,claude-x,ws1,key-a,output_tokens,500,\n"
                "2026-12-21T03:00:00Z,claude-x,ws1,key-a,uncached_input_tokens,1500,\n")
        rows = usage.from_csv(text, "t", SIGS.columns)
        self.assertEqual("anthropic", rows[0]["provider"])
        self.assertEqual(3, rows[0]["hour"])
        self.assertEqual(500, rows[0]["output"])
        self.assertEqual(1500, rows[1]["input"])
        with self.assertRaises(ValueError):
            usage.from_csv("a,b\n1,2\n", "t", SIGS.columns)
        with self.assertRaises(ValueError):
            usage.from_csv("date,cost\n2026-12-01,3\n", "t", SIGS.columns)
        rows = usage.from_csv("date,cost\n2026-12-01,$3.50\n", "t", SIGS.columns, provider="openai")
        self.assertEqual(3.5, rows[0]["cost"])

    def test_parse_time(self):
        self.assertEqual(usage.parse_time("2026-12-21"), usage.parse_time("1797811200"))
        self.assertEqual(usage.parse_time("2026-12-21T00:00:00Z"), usage.parse_time(1797811200))
        self.assertIsNone(usage.parse_time("yesterday"))


class TestAlarms(unittest.TestCase):
    def kinds(self, findings):
        return sorted((f["kind"], f["level"]) for f in findings)

    def test_quiet_month_is_quiet(self):
        self.assertEqual([], usage.alarms(_rows(), _cfg(), "2026-12-21"))

    def test_budget(self):
        cfg = _cfg("[budget]\ndaily = 10\nmonthly = 25\n")
        f = usage.alarms(_rows(last_cost=12.0), cfg, "2026-12-21")
        self.assertIn(("spend", "high"), self.kinds(f))
        monthly = [x for x in f if x["key"].startswith("spend:monthly:")]
        self.assertTrue(monthly)
        f = usage.alarms(_rows(last_cost=8.5), _cfg("[budget]\ndaily_openai = 10\n"), "2026-12-21")
        self.assertEqual([("spend", "medium")], [k for k in self.kinds(f) if k[0] == "spend"])
        self.assertEqual("openai", f[0]["provider"])

    def test_spike_needs_history(self):
        f = usage.alarms(_rows(last_cost=30.0), _cfg(), "2026-12-21")
        self.assertEqual([("spike", "high")], self.kinds(f))
        f = usage.alarms(_rows(days=3, last_cost=30.0), _cfg(), "2026-12-21")
        self.assertEqual([], f)
        f = usage.alarms(_rows(last_cost=4.0), _cfg(), "2026-12-21")      # under spike_min_cost
        self.assertEqual([], f)

    def test_new_key_model_and_project(self):
        rows = _rows()
        rows.append(usage.row("openai", usage.parse_time("2026-12-21"), False, "usage", "api", "k-new", "p-new",
                              "m-new", requests=5, input=100, output=10))
        f = usage.alarms(rows, _cfg(), "2026-12-21")
        self.assertEqual([("new-key", "medium"), ("new-key", "medium"), ("new-model", "low")], self.kinds(f))
        f = usage.alarms(rows, _cfg("[alarms]\nallowed_models = m1\nknown_keys = k1 k-new\n"), "2026-12-21")
        self.assertEqual([("new-key", "medium"), ("new-model", "medium")], self.kinds(f))
        self.assertEqual("p-new", [x for x in f if x["kind"] == "new-key"][0]["project"])
        # no history: nothing is "new"
        self.assertEqual([], usage.alarms(_rows(days=2), _cfg(), "2026-12-21"))

    def test_retired_key(self):
        f = usage.alarms(_rows(key="old-1"), _cfg("[alarms]\nretired_keys = old-1\n"), "2026-12-21")
        self.assertEqual([("retired-key", "high"), ("retired-key", "high")], self.kinds(f))

    def test_tokens_per_key(self):
        rows = _rows()
        rows[-1]["input"] = 5000000
        f = usage.alarms(rows, _cfg("[alarms]\nspike_min_tokens = 1e12\n"), "2026-12-21")
        self.assertEqual([("tokens", "medium")], self.kinds(f))

    def test_quiet_hours_with_offset(self):
        rows = _rows()
        t = usage.parse_time("2026-12-21T02:00:00Z")
        rows.append(usage.row("openai", t, True, "usage", "api", "k1", "p1", "m1", requests=50, input=10, output=1))
        cfg = _cfg("[alarms]\nquiet_hours = 3-4\nutc_offset = +01:00\n")
        f = usage.alarms(rows, cfg, "2026-12-21")
        self.assertEqual([("odd-hours", "medium")], self.kinds(f))
        self.assertIn("local hours 3", f[0]["signals"][0]["detail"])
        self.assertEqual([], usage.alarms(rows, _cfg("[alarms]\nquiet_hours = 22-23\n"), "2026-12-21"))

    def test_config_errors(self):
        for text in ("[alarms]\nquiet_hours = 25\n", "[nope]\n", "[budget]\nweekly = 3\n", "[own]\nkeys = abc\n",
                     "[alarms]\nutc_offset = noon\n"):
            with self.assertRaises(ValueError, msg=text):
                _cfg(text)


class TestPoll(TempDir):
    def test_openai_and_anthropic_with_paging(self):
        calls = []

        def opener(req, timeout):
            calls.append((req.full_url, dict(req.header_items())))
            u = req.full_url
            if "api.openai.com" in u and "usage/completions" in u and "page=" not in u and "bucket_width=1d" in u:
                body = {"object": "page", "has_more": True, "next_page": "p2", "data": [
                    {"object": "bucket", "start_time": 1797724800, "end_time": 1797811200, "results": [
                        {"object": "organization.usage.completions.result", "input_tokens": 5, "output_tokens": 1,
                         "num_model_requests": 1, "api_key_id": "key_a", "project_id": "proj_a", "model": "m"}]}]}
            elif "api.openai.com" in u and "costs" in u:
                body = {"object": "page", "has_more": False, "data": [
                    {"object": "bucket", "start_time": 1797724800, "end_time": 1797811200, "results": [
                        {"object": "organization.costs.result", "amount": {"value": 1.25, "currency": "usd"},
                         "project_id": "proj_a"}]}]}
            elif "api.openai.com" in u:
                body = {"object": "page", "has_more": False, "data": []}
            elif "cost_report" in u:
                body = {"has_more": False, "data": [{"starting_at": "2026-12-20T00:00:00Z",
                                                     "ending_at": "2026-12-21T00:00:00Z",
                                                     "results": [{"amount": "250", "currency": "USD"}]}]}
            else:
                body = {"has_more": False, "data": []}
            return FakeResponse(200, json.dumps(body).encode())

        cfgp = self.write("kw.ini", "[keywatch]\nstate = %s\n" % self.state.replace("\\", "/"))
        env = {"OPENAI_ADMIN_KEY": KEYS["openai-admin"], "ANTHROPIC_ADMIN_KEY": KEYS["anthropic-admin"]}
        with mock.patch.dict(os.environ, env), mock.patch.object(usage, "_open", opener):
            code, out, err = run_cli("keywatch", "usage", "-c", cfgp, "--poll", "--json", "--no-alert",
                                     "--as-of", "2026-12-21")
        self.assertEqual(0, code, err)
        assert_no_key(self, out + err)
        urls = [u for u, _ in calls]
        self.assertTrue(any("page=p2" in u for u in urls))
        first = [u for u in urls if "usage/completions" in u][0]
        self.assertIn("group_by=api_key_id&group_by=project_id&group_by=model", first)
        anth = [u for u in urls if "usage_report/messages" in u][0]
        self.assertIn("group_by%5B%5D=api_key_id", anth)
        hdr = [h for u, h in calls if "anthropic.com" in u][0]
        self.assertEqual(KEYS["anthropic-admin"], hdr["X-api-key"])
        self.assertEqual("2023-06-01", hdr["Anthropic-version"])
        oa = [h for u, h in calls if "openai.com" in u][0]
        self.assertEqual("Bearer " + KEYS["openai-admin"], oa["Authorization"])
        st = usage.State(self.state)
        rows = st.rows()
        st.close()
        self.assertIn(2.5, [r["cost"] for r in rows if r["provider"] == "anthropic"])
        self.assertIn(1.25, [r["cost"] for r in rows if r["provider"] == "openai"])

    def test_http_error_is_reported_without_key(self):
        import urllib.error

        def opener(req, timeout):
            raise urllib.error.HTTPError(req.full_url, 403, "Forbidden", {}, None)
        with mock.patch.dict(os.environ, {"OPENAI_ADMIN_KEY": KEYS["openai-admin"]}, clear=False), \
                mock.patch.dict(os.environ, {"ANTHROPIC_ADMIN_KEY": ""}), mock.patch.object(usage, "_open", opener):
            code, out, err = run_cli("keywatch", "usage", "--state", self.state, "--poll", "--no-alert")
        self.assertEqual(2, code)
        self.assertIn("HTTP 403", out)
        assert_no_key(self, out + err)

    def test_poll_without_key(self):
        with mock.patch.dict(os.environ, {"OPENAI_ADMIN_KEY": "", "ANTHROPIC_ADMIN_KEY": ""}):
            code, _, err = run_cli("keywatch", "usage", "--state", self.state, "--poll")
        self.assertEqual(2, code)
        self.assertIn("no admin key", err)

    def test_admin_key_file(self):
        p = self.write("admin.key", KEYS["openai-admin"] + "\n")
        if os.name == "posix":
            os.chmod(p, 0o600)
        cfg = Config(text="[openai]\nadmin_key_file = %s\n" % p.replace("\\", "/"))
        self.assertEqual(KEYS["openai-admin"], cfg.admin_key("openai"))
        if os.name == "posix":
            os.chmod(p, 0o644)
            with self.assertRaises(ValueError):
                cfg.admin_key("openai")


class TestUsageCli(TempDir):
    def test_samples_and_alert_once(self):
        cfgp = self.write("kw.ini", open(os.path.join(EX, "keywatch.ini"), encoding="utf-8").read().replace(
            "webhook =\n", "webhook = https://hooks.example.com/x\n", 1))
        sent = []
        args = ["keywatch", "usage", "-c", cfgp, "--state", self.state, "--json", "--as-of", "2026-12-21",
                "--import", os.path.join(EX, "keywatch-openai-usage.json"),
                "--import", os.path.join(EX, "keywatch-anthropic-usage.json"),
                "--import", os.path.join(EX, "keywatch-google-billing.csv")]
        with mock.patch("agentwall.respond.alerts.RespondNotifier.send", lambda self, msg: sent.append(msg)):
            code, out, err = run_cli(*args)
            self.assertEqual(1, code, err)
            data = json.loads(out)
            kinds = {f["kind"] for f in data["findings"]}
            self.assertEqual({"spend", "spike", "new-key", "new-model", "odd-hours"}, kinds)
            first = len(sent)
            self.assertEqual(3, first)          # the high ones
            code, out, err = run_cli(*args)
            self.assertEqual(first, len(sent))  # already alerted
            self.assertEqual(0, json.loads(out)["stats"]["alerts queued"])

    def test_bad_as_of(self):
        code, _, err = run_cli("keywatch", "usage", "--state", self.state, "--as-of", "soon")
        self.assertEqual(2, code)

    def test_empty_state(self):
        code, out, _ = run_cli("keywatch", "usage", "--state", self.state, "--no-alert")
        self.assertEqual(0, code)
        self.assertIn("no usage data yet", out)


class TestEvents(unittest.TestCase):
    def test_kinds_registered(self):
        for k in ("leak", "key-in-log", "spend", "spike", "new-key"):
            self.assertEqual(0, events.SCORES["keywatch-" + k])
            self.assertEqual("keywatch", events.SIGNALS["keywatch-" + k])

    def test_fingerprint_ignores_line(self):
        a = {"rule": "groq", "digest": "sha256:1", "path": "a\\b.env", "line": 3}
        b = dict(a, line=9, path="a/b.env")
        self.assertEqual(output.fingerprint(a), output.fingerprint(b))


if __name__ == "__main__":
    unittest.main()
