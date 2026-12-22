"""The playbooks are documents only: check that their relative links and anchors resolve."""

import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PLAYBOOKS = os.path.join(ROOT, "docs", "playbooks")
EXPECTED = [
    "README.md",
    "helpdesk-identity.md",
    "callback.md",
    "mfa-rollout.md",
    "payment-change.md",
    "deepfake-drills.md",
    "agent-intrusion-ir.md",
]

LINK = re.compile(r"\]\(([^)\s]+)\)")
FENCE = re.compile(r"^```.*?^```", re.M | re.S)


def _read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def _slug(heading):
    """GitHub's anchor for a heading: lower case, punctuation dropped, spaces to hyphens."""
    s = heading.strip().lower()
    s = re.sub(r"[^\w\- ]", "", s)
    return s.replace(" ", "-")


def _anchors(path):
    text = FENCE.sub("", _read(path))
    return {_slug(m.group(1)) for m in re.finditer(r"^#{1,6}\s+(.+?)\s*#*\s*$", text, re.M)}


def _links(path):
    text = FENCE.sub("", _read(path))
    for target in LINK.findall(text):
        if re.match(r"^[a-z][a-z0-9+.-]*:", target):
            continue  # http(s), mailto
        yield target


class PlaybookLinks(unittest.TestCase):
    def test_all_playbooks_present(self):
        for name in EXPECTED:
            self.assertTrue(os.path.isfile(os.path.join(PLAYBOOKS, name)), name)

    def test_index_lists_every_playbook(self):
        index = _read(os.path.join(PLAYBOOKS, "README.md"))
        for name in EXPECTED[1:]:
            self.assertIn("(%s)" % name, index)

    def test_relative_links_and_anchors_resolve(self):
        files = [os.path.join(PLAYBOOKS, n) for n in sorted(os.listdir(PLAYBOOKS)) if n.endswith(".md")]
        files += [os.path.join(ROOT, "README.md"), os.path.join(ROOT, "ROADMAP.md")]
        checked = 0
        for path in files:
            for target in _links(path):
                rel, _, anchor = target.partition("#")
                dest = os.path.normpath(os.path.join(os.path.dirname(path), rel)) if rel else path
                if path.startswith(PLAYBOOKS) or "playbooks" in rel:
                    with self.subTest(file=os.path.relpath(path, ROOT), link=target):
                        self.assertTrue(os.path.exists(dest), "missing: %s" % target)
                        if anchor and dest.endswith(".md"):
                            self.assertIn(anchor, _anchors(dest), "no heading for #%s" % anchor)
                    checked += 1
        self.assertGreater(checked, 20)

    def test_external_links_are_https(self):
        for name in EXPECTED:
            text = _read(os.path.join(PLAYBOOKS, name))
            for target in LINK.findall(text):
                self.assertFalse(target.startswith("http:"), "%s: %s" % (name, target))


if __name__ == "__main__":
    unittest.main()
