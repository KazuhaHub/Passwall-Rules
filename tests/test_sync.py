"""The guards on unreviewed sources, and the matcher the upstream sync uses."""

import ipaddress
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import rulesfile  # noqa: E402
import sync  # noqa: E402

SRC = {"id": "t", "url": "https://example.invalid/"}


def nets(*values):
    return [ipaddress.ip_network(v) for v in values]


class OfficialGuardTest(unittest.TestCase):
    def check(self, published, before=(), others=(), force=False):
        other_nets = [(ipaddress.ip_network(o), o) for o in others]
        sync.check_official(SRC, nets(*published), list(before), other_nets, force)

    def test_accepts_ordinary_ranges(self):
        self.check(["91.108.4.0/22", "2001:b28:f23d::/48"], before=["91.108.4.0/22"])

    def test_rejects_wide_ranges_even_when_forced(self):
        for wide in ("0.0.0.0/0", "91.0.0.0/8", "2000::/3", "2a0a::/16"):
            with self.assertRaises(sync.SyncError, msg=wide):
                self.check([wide], force=True)

    def test_rejects_private_space(self):
        with self.assertRaises(sync.SyncError):
            self.check(["10.1.0.0/16"])

    def test_rejects_overlap_with_another_group(self):
        with self.assertRaises(sync.SyncError):
            self.check(["17.249.0.0/16"], others=["17.249.8.0/24"])
        with self.assertRaises(sync.SyncError):
            self.check(["17.249.8.0/24"], others=["17.249.0.0/16"])

    def test_allows_a_declared_exception_inside_a_wider_rule(self):
        src = dict(SRC, allow_overlap=["17.0.0.0/8"])
        others = [(ipaddress.ip_network("17.0.0.0/8"), "IP-CIDR,17.0.0.0/8,X")]
        sync.check_official(src, nets("17.249.0.0/16"), [], others)
        with self.assertRaises(sync.SyncError):
            sync.check_official(SRC, nets("17.249.0.0/16"), [], others)

    def test_rejects_a_source_that_lost_most_ranges(self):
        before = ["91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22"]
        with self.assertRaises(sync.SyncError):
            self.check(["91.108.4.0/22"], before=before)
        self.check(["91.108.4.0/22"], before=before, force=True)

    def test_rejects_a_burst_of_new_ranges(self):
        many = ["91.108.%d.0/24" % i for i in range(sync.MAX_NEW_RANGES + 1)]
        with self.assertRaises(sync.SyncError):
            self.check(many + ["149.154.160.0/20"], before=["149.154.160.0/20"])


class OfficialIsolationTest(unittest.TestCase):
    """One source that cannot be read must not hold back the others."""

    def test_a_failing_source_leaves_the_others_applied(self):
        import json
        import shutil
        import tempfile
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        saved = (sync.RULES, sync.LOCK, sync.source_cidrs)
        self.addCleanup(lambda: setattr(sync, "RULES", saved[0]))
        self.addCleanup(lambda: setattr(sync, "LOCK", saved[1]))
        self.addCleanup(lambda: setattr(sync, "source_cidrs", saved[2]))
        for name in ("RULES", "LOCK"):
            copy = os.path.join(tmp, os.path.basename(getattr(sync, name)))
            shutil.copy(getattr(sync, name), copy)
            setattr(sync, name, copy)
        with open(sync.LOCK, encoding="utf-8") as f:
            before = json.load(f)["official"]

        def fake(src):
            if src["id"] == "telegram":
                return nets(*(before["telegram"]["ranges"] + ["95.161.64.0/20"]))
            if src["id"] == "anthropic":
                raise sync.SyncError("fetch failed")
            return nets(*before[src["id"]]["ranges"])

        sync.source_cidrs = fake

        class Args:
            write = True
            force = False

        self.assertNotEqual(sync.sync_official(Args()), 0)
        with open(sync.LOCK, encoding="utf-8") as f:
            after = json.load(f)["official"]
        self.assertIn("95.161.64.0/20", after["telegram"]["ranges"])
        self.assertEqual(after["anthropic"], before["anthropic"])
        with open(sync.RULES, encoding="utf-8") as f:
            self.assertIn("IP-CIDR,95.161.64.0/20,", f.read())


class ExtractTest(unittest.TestCase):
    def test_whole_lines_ignores_ranges_in_prose(self):
        text = "160.79.104.0/23\n`153.61.224.0/22`\nThe range 160.79.104.0/21 is outbound.\n2607:6bc0::/48\n"
        got = [str(n) for n in sync.extract_cidrs(text, whole_lines=True)]
        self.assertEqual(got, ["160.79.104.0/23", "153.61.224.0/22", "2607:6bc0::/48"])

    def test_whole_lines_fails_on_a_malformed_range(self):
        with self.assertRaises(sync.SyncError):
            sync.extract_cidrs("91.108.4.1/22\n", whole_lines=True)

    def test_markdown_section(self):
        text = "## Outbound\n1.2.3.0/24\n## Inbound IP addresses\n5.6.7.0/24\n## Other\n9.9.9.0/24\n"
        self.assertEqual(sync.markdown_section(text, "Inbound IP addresses").strip(), "5.6.7.0/24")
        with self.assertRaises(sync.SyncError):
            sync.markdown_section(text, "Missing")


class MatcherTest(unittest.TestCase):
    def setUp(self):
        lines = ["- DOMAIN-SUFFIX,example.com,A", "- DOMAIN,www.host.net,B",
                 "- DOMAIN-KEYWORD,track,C", "- IP-CIDR,10.0.0.0/8,A,no-resolve"]
        self.m = rulesfile.Matcher(list(enumerate(rulesfile.parse_rule(x) for x in lines)))

    def rule(self, kind, value):
        return rulesfile.Rule(kind, rulesfile.normalize_value(kind, value), "")

    def test_matching(self):
        self.assertTrue(self.m.matching(self.rule("DOMAIN", "a.example.com")))
        self.assertTrue(self.m.matching(self.rule("DOMAIN-SUFFIX", "example.com")))
        self.assertTrue(self.m.matching(self.rule("DOMAIN-SUFFIX", "mytracker.org")))
        self.assertTrue(self.m.matching(self.rule("IP-CIDR", "10.2.0.0/16")))
        self.assertFalse(self.m.matching(self.rule("DOMAIN-SUFFIX", "host.net")))
        self.assertFalse(self.m.matching(self.rule("DOMAIN", "example.org")))
        self.assertFalse(self.m.matching(self.rule("IP-CIDR", "11.0.0.0/8")))

    def test_covered_by(self):
        self.assertEqual([r.value for _, r in self.m.covered_by(self.rule("DOMAIN-SUFFIX", "host.net"))],
                         ["www.host.net"])
        self.assertEqual(self.m.covered_by(self.rule("DOMAIN-SUFFIX", "other.net")), [])


if __name__ == "__main__":
    unittest.main()
