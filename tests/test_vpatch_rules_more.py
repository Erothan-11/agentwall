# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Curated virtual patches beyond the first five: version ranges of every
rule (inside, at the fix, other branches), what each denies and what it
lets through, with the nginx key regexes run by Python re over the key
nginx builds; encoded and PHP-equivalent parameter names; ModSecurity name
selectors; the WordPress bridge file; application rules from exposure."""

import json
import re
import unittest

import helpers  # noqa: F401

from agentwall.targets import deny
from agentwall.vpatch import apply as ap
from agentwall.vpatch import inventory, match, rules

CUR = rules.load([rules.DEFAULT_RULES])


def comp(ctype, slug, version):
    if ctype == "app":
        return inventory.app_component("x.example.com", slug, version, "declared", "high")
    return inventory.Component("www.example.com", ctype, slug, version)


def nginx_hit(rule, key):
    rxs, _n = deny._key_lines(rule.deny_rule("", ""))
    return any(re.search(x, key, re.I) for x in rxs)


class Ranges(unittest.TestCase):
    CASES = {
        "wp-automatic-csv": ("plugin", "wp-automatic", ["3.92.0", "3.0"], ["3.92.1", "4.0"]),
        "hunk-companion-import": ("plugin", "hunk-companion", ["1.8.5"], ["1.9.0"]),
        "really-simple-security-2fa": ("plugin", "really-simple-ssl", ["9.0.0", "9.1.1.1"], ["8.9", "9.1.2"]),
        "post-smtp-connect-app": ("plugin", "post-smtp", ["2.8.7"], ["2.8.8"]),
        "suretriggers-automation-action": ("plugin", "suretriggers", ["1.0.78"], ["1.0.79"]),
        "duplicator-download": ("plugin", "duplicator", ["1.3.26"], ["1.3.28"]),
        "confluence-setup": ("app", "confluence", ["8.0.0", "8.3.2", "8.4.2", "8.5.1"],
                             ["7.19.15", "8.3.3", "8.4.3", "8.5.2", "8.6.0"]),
        "confluence-setup-restore": ("app", "confluence", ["7.19.15", "8.3.3", "8.5.2", "8.6.0"],
                                     ["7.19.16", "8.3.4", "8.4.4", "8.5.3", "8.6.1"]),
        "jira-contact-administrators": ("app", "jira", ["7.6.13", "8.0.2", "8.2.2"],
                                        ["4.3.9", "7.6.14", "7.13.5", "8.1.2", "8.2.3"]),
        "jenkins-cli": ("app", "jenkins", ["2.426.2", "2.440", "2.441"], ["2.426.3", "2.440.1", "2.442"]),
        "grafana-snapshots": ("app", "grafana", ["7.5.10", "8.1.5"], ["2.0.0", "7.5.11", "8.1.6"]),
    }

    def test_affected_and_fixed(self):
        for name, (ctype, slug, bad, good) in self.CASES.items():
            r = CUR[name]
            self.assertTrue(r.reference.startswith("https://"), name)
            self.assertTrue(r.cves, name)
            for v in bad:
                self.assertTrue(r.applies(comp(ctype, slug, v)), "%s should cover %s" % (name, v))
            for v in good:
                self.assertFalse(r.applies(comp(ctype, slug, v)), "%s should not cover %s" % (name, v))
            self.assertFalse(r.applies(comp(ctype, slug + "-other", bad[0])))


class Requests(unittest.TestCase):
    def test_what_is_denied_and_what_passes(self):
        table = [
            ("wp-automatic-csv", "POST:/wp-content/plugins/wp-automatic/inc/csv.php?", True),
            ("wp-automatic-csv", "GET:/wp-content/plugins/wp-automatic/js/main.js?", False),
            ("hunk-companion-import", "POST:/wp-json/hc/v1/themehunk-import?", True),
            ("hunk-companion-import", "POST:/index.php?rest_route=%2Fhc%2Fv1%2Fthemehunk-import", True),
            ("hunk-companion-import", "GET:/wp-json/hc/v1/themehunk-import?", False),
            ("really-simple-security-2fa", "POST:/wp-json/reallysimplessl/v1/two_fa/skip_onboarding?", True),
            ("suretriggers-automation-action", "POST:/?rest_route=/sure-triggers/v1/automation/action", True),
            ("suretriggers-automation-action", "POST:/wp-json/sure-triggers/v1/other?", False),
            ("duplicator-download", "GET:/wp-admin/admin-ajax.php?action=duplicator_download&file=../wp-config.php", True),
            ("duplicator-download", "GET:/wp-admin/admin-ajax.php?action=duplicator_download&file=%2E%2E%2Fwp-config.php",
             True),
            ("duplicator-download", "GET:/wp-admin/admin-ajax.php?action=duplicator_download&file=backup.zip", False),
            ("confluence-setup", "GET:/setup/setupadministrator.action?", True),
            ("confluence-setup", "GET:/server-info.action?", False),
            ("confluence-setup-restore", "POST:/json/setup-restore.action?synchronous=true", True),
            ("jira-contact-administrators", "POST:/secure/ContactAdministrators!default.jspa?", True),
            ("jenkins-cli", "POST:/cli?remoting=false", True),
            ("jenkins-cli", "GET:/client/?", False),
            ("grafana-snapshots", "GET:/api/snapshots/AbCdEf?", True),
            ("grafana-snapshots", "GET:/api/dashboards/uid/x?", False),
        ]
        for name, key, want in table:
            self.assertEqual(nginx_hit(CUR[name], key), want, "%s %s" % (name, key))

    def test_encoded_and_php_equivalent_names(self):
        r = deny.DenyRule("t", paths=["/*"], query=["swp_debug=load_options"])
        rxs, _n = deny._key_lines(r)

        def hit(q):
            return any(re.search(x, "GET:/wp-admin/admin-post.php?" + q, re.I) for x in rxs)
        for q in ("swp_debug=load_options", "swp.debug=load_options", "swp%5Fdebug=load_options",
                  "swp+debug=load_options", "swp[debug=load_options", "%73wp_debug=load%5Foptions",
                  "a=1&swp_debug=lo%61d_options"):
            self.assertTrue(hit(q), q)
        for q in ("xswp_debug=load_options", "swp_debug=other", "swp_debugx=load_options", "swp-debug=load_options"):
            self.assertFalse(hit(q), q)
        k = deny.DenyRule("k", paths=["/wp-admin/admin-ajax.php"], methods=["POST"], args=["action=uploadFontIcon"])
        rxs, _n = deny._key_lines(k)
        self.assertTrue(any(re.search(x, "POST:/wp-admin/admin-ajax.php?action=upload%46ontIcon", re.I) for x in rxs))
        self.assertTrue(any(re.search(x, "POST:/wp-admin/admin-ajax.php?%61ction=uploadFontIcon", re.I) for x in rxs))

    def test_modsecurity_selects_php_equivalent_names(self):
        r = deny.DenyRule("t", paths=["/*"], query=["swp_debug=load_options"], args=["action=x"])
        text = deny.modsecurity([r])
        self.assertIn("ARGS_GET:/^swp[_.\\x20\\[]debug$/", text)
        self.assertIn("ARGS:action", text)

    def test_wordpress_bridge_file(self):
        r = CUR["kaswara-upload-font-icon"].deny_rule("www.example.com: kaswara@3.0.1", "2027-01-09T00:00:00Z")
        b = CUR["bricks-render-element"].deny_rule("", "")
        doc = json.loads(deny.build([r, b], ["wordpress"])["vpatch-wordpress.json"])
        kas = doc["rules"][0]
        self.assertEqual(kas["args"], [["action", "uploadFontIcon"]])
        self.assertEqual(kas["methods"], ["POST"])
        self.assertTrue(re.match(kas["paths"][0], "/wp-admin/admin-ajax.php"))
        self.assertEqual(doc["rules"][1]["routes"], ["/bricks/v1/render_element"])
        with open(helpers.os.path.join(helpers.ROOT, "contrib", "vpatch-wp", "agentwall-vpatch.php"),
                  encoding="utf-8") as f:
            php = f.read()
        self.assertTrue(php.startswith("<?php\n// Copyright (c) 2026 Fran Rudes (@Erothan-11)"))
        for needle in ("vpatch-wordpress.json", "rest_pre_dispatch", "php://input", "AGENTWALL_VPATCH_RULES"):
            self.assertIn(needle, php)


class AppPlan(unittest.TestCase):
    def test_apply_plans_app_rules_from_exposure_versions(self):
        report = {"targets": [{"host": "wiki.example.com", "findings": [
            {"check": "apps", "component": {"type": "app", "slug": "confluence", "version": "8.5.1",
                                            "confidence": "high"}}]},
            {"host": "ci.example.com", "findings": [
                {"check": "apps", "component": {"type": "app", "slug": "jenkins", "version": "2.442",
                                                "confidence": "high"}}]}]}
        comps = inventory.from_exposure(report)
        state = ap.State(None)
        added, _r = ap.plan(state, CUR, comps, [], 7 * 86400, 1798243200)
        self.assertEqual(added, ["confluence-setup", "confluence-setup-restore"])
        self.assertIn("wiki.example.com: confluence@8.5.1", state.rules["confluence-setup"]["covers"])
        files = deny.build(ap.deny_rules(state, CUR, 1798243200), ["nginx", "apache", "traefik"])
        self.assertIn("/setup/", files["vpatch-http.conf"])
        # The instance is updated: the rules go.
        fixed = [inventory.app_component("wiki.example.com", "confluence", "8.5.4", "passive", "high")]
        gone = ap.expire(state, fixed, 1798243200 + 60)
        self.assertEqual(sorted(n for n, _w in gone), ["confluence-setup", "confluence-setup-restore"])

class CuratedAppRows(unittest.TestCase):
    def test_rule_ranges_give_precise_rows_for_apps(self):
        kev = {"CVE-2023-22515": {"date_added": "2023-10-05", "ransomware": False}}
        c = comp("app", "confluence", "8.5.1")
        rows = match.curated_apps([c], CUR, kev)
        by = {m.rules[0]: m for m in rows}
        self.assertEqual(set(by), {"confluence-setup", "confluence-setup-restore"})
        self.assertEqual(by["confluence-setup"].priority, "critical")          # in KEV
        self.assertEqual(by["confluence-setup-restore"].priority, "high")      # exploited = yes
        self.assertIn("fixed release of your branch", by["confluence-setup"].action())
        self.assertIn("virtual patch: confluence-setup", by["confluence-setup"].action())
        # 8.5.2 has the /setup fix but not the restore one; 8.5.3 has both
        self.assertEqual([m.rules[0] for m in match.curated_apps([comp("app", "confluence", "8.5.2")], CUR)],
                         ["confluence-setup-restore"])
        self.assertEqual(match.curated_apps([comp("app", "confluence", "8.5.3")], CUR), [])
        # no version: no precise row (the KEV product row says "check your version")
        self.assertEqual(match.curated_apps([comp("app", "confluence", "")], CUR), [])
        # the KEV product row leaves out what a curated row already covers
        from agentwall.vpatch import apps
        kp = match.kev_products([c], kev, rows, apps.load())
        self.assertEqual(kp, [])


if __name__ == "__main__":
    unittest.main()
