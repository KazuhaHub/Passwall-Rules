"""Checks every change to rules/default-rules.yaml must pass.

Ported from the panel's internal/seed/ruleset_hygiene_test.go, plus checks on
the structure the sync tools and the published index rely on.
"""

import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import rulesfile  # noqa: E402

RULES = os.path.join(ROOT, "rules", "default-rules.yaml")
PROXY = "🚀 节点选择"


def route_domain(rules, host):
    """Target of the first domain rule matching host."""
    for r in rules:
        if r.kind == "DOMAIN" and host == r.value:
            return r.target
        if r.kind == "DOMAIN-SUFFIX" and (host == r.value or host.endswith("." + r.value)):
            return r.target
        if r.kind == "DOMAIN-KEYWORD" and r.value in host:
            return r.target
        if r.kind == "MATCH":
            return r.target
    return ""


class RulesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rf = rulesfile.RulesFile(RULES)
        cls.indexed = cls.rf.rules()
        cls.rules = [r for _, r in cls.indexed]

    def test_no_dead_rules(self):
        # First match wins: a repeat, or a rule covered by an earlier
        # DOMAIN-SUFFIX or DOMAIN-KEYWORD, can never apply.
        seen, suffixes, keywords, problems = {}, {}, [], []
        for line, r in self.indexed:
            if r.kind in ("AND", "GEOSITE", "GEOIP", "MATCH", "NETWORK"):
                continue
            key = (r.kind, r.value, "" if r.kind.startswith("DOMAIN") else ",".join(r.options))
            if key in seen:
                problems.append("line %d %s,%s repeats line %d" % (line + 1, r.kind, r.value, seen[key] + 1))
                continue
            seen[key] = line
            if r.kind in ("DOMAIN", "DOMAIN-SUFFIX"):
                parts = r.value.split(".")
                for j in range(len(parts)):
                    if r.kind == "DOMAIN-SUFFIX" and j == 0:
                        continue
                    at = suffixes.get(".".join(parts[j:]))
                    if at is not None:
                        problems.append("line %d %s,%s is covered by the DOMAIN-SUFFIX at line %d"
                                        % (line + 1, r.kind, r.value, at + 1))
                        break
            if r.kind.startswith("DOMAIN"):
                for kw_line, kw in keywords:
                    if kw in r.value:
                        problems.append("line %d %s,%s is covered by the DOMAIN-KEYWORD at line %d"
                                        % (line + 1, r.kind, r.value, kw_line + 1))
                        break
            if r.kind == "DOMAIN-SUFFIX":
                suffixes[r.value] = line
            elif r.kind == "DOMAIN-KEYWORD":
                keywords.append((line, r.value))
        self.assertEqual(problems, [], "\n".join(problems[:40]))

    def test_specific_hosts_reach_their_group(self):
        for host, want in {
            "kazuha.us": "DIRECT",
            "panel.kazuha.us": "DIRECT",
            "copilot.microsoft.com": "💬 Ai平台",
            "copilot.cloud.microsoft": "💬 Ai平台",
            "sydney.bing.com": "💬 Ai平台",
            "ai.azure.com": "💬 Ai平台",
            "openaiapi-site.azureedge.net": "💬 Ai平台",
            "grok.com": "💬 Ai平台",
            "x.ai": "💬 Ai平台",
            "notebooklm.google.com": "💬 Ai平台",
            "netflix.com.edgesuite.net": "🎥 奈飞视频",
            "dns.google": "🎥 奈飞视频",
            "appboot.netflix.com": "REJECT",
            "ios.prod.cloud.netflix.com": "REJECT",
            "ios.ngp.prod.cloud.netflix.com": "REJECT",
            "www.bing.com": "Ⓜ️ 微软Bing",
            "www.netflix.com": "🎥 奈飞视频",
            "api.push.apple.com": "📢 苹果推送",
            "www.apple.com": "🍎 苹果服务",
            "claude.ai": "💬 Ai平台",
            "www.hulu.com": "🎬 葫芦视频 Hulu",
            "play.hulustream.com": "🎬 葫芦视频 Hulu",
            "www.hulu.jp": "🌍 国外媒体",
            "www.meta.ai": "💬 Ai平台",
            "ai.meta.com": "💬 Ai平台",
            "aidemos.meta.com": "💬 Ai平台",
            "www.llama.com": "💬 Ai平台",
            "applink.muse.ai": "💬 Ai平台",
            "www.meta.com": "🚀 节点选择",
            "chat.com": "💬 Ai平台",
            "www.chat.com": "💬 Ai平台",
            "www.snapchat.com": "🚀 节点选择",
        }.items():
            self.assertEqual(route_domain(self.rules, host), want, host)

    def test_special_cases_come_after_udp_policy(self):
        udp_at = max((i for i, r in enumerate(self.rules)
                      if r.kind == "NETWORK" and r.value.lower() == "udp"), default=-1)
        self.assertGreaterEqual(udp_at, 0, "general UDP rule not found")
        special = {"kazuha.org", "kazuha.us", "sydney.bing.com", "copilot.microsoft.com",
                   "copilot.cloud.microsoft", "ai.azure.com", "openaiapi-site.azureedge.net",
                   "ai.meta.com", "aidemos.meta.com", "llama.com", "muse.ai"}
        for i, r in enumerate(self.rules):
            if r.value in special:
                self.assertGreater(i, udp_at, "%s comes before the general UDP rule" % r.value)

    def test_google_names_resolved_abroad_reach_the_proxy(self):
        # The panel's Mihomo template resolves these abroad, so a DIRECT rule
        # would dial a Google address that times out from mainland China.
        for host in ("dl.google.com", "dl.l.google.com", "cache.pack.google.com", "tools.google.com",
                     "tools.l.google.com", "toolbarqueries.google.com", "safebrowsing-cache.google.com",
                     "ssl-google-analytics.l.google.com", "googletraveladservices.com", "crl.pki.goog",
                     "ocsp.pki.goog", "app-measurement.com", "clickserve.dartsearch.net"):
            got = route_domain([r for r in self.rules if r.kind != "MATCH"], host)
            self.assertEqual(got, PROXY, host)

    def test_only_supported_rule_kinds(self):
        for line, r in self.indexed:
            self.assertIn(r.kind, rulesfile.SUPPORTED_KINDS, "line %d" % (line + 1))

    def test_ai_group_is_listed_right_after_the_main_selector(self):
        # The service group most often pinned to an exit of its own.
        self.assertEqual(self.rf.group_order()[:3], ["🚀 节点选择", "💬 Ai平台", "🎮 UDP控制"])

    def test_every_target_is_a_declared_group(self):
        groups = set(self.rf.group_order())
        self.assertEqual(len(groups), len(self.rf.group_order()), "proxy_group_order repeats a group")
        for line, r in self.indexed:
            self.assertTrue(r.target in groups or r.target in rulesfile.BUILTIN_TARGETS,
                            "line %d targets %r, not in proxy_group_order" % (line + 1, r.target))

    def test_source_can_be_stamped_on_publishing(self):
        # A YAML parser drops blank lines at the end of the rules, so a digest
        # taken here would differ from the panel's; and the `official` block
        # belongs to the published file only.
        self.assertTrue(self.rf.lines[-1].strip(), "the rules end with a blank line")
        self.assertFalse([l for l in self.rf.header if l.startswith("official:")])
        self.assertEqual(self.rf.header.count("proxy_group_order:"), 1)
        for line in self.rf.header:
            s = line.strip()
            if s.startswith("- "):
                # The order is read without a YAML parser: plain single-quoted
                # names only.
                self.assertRegex(s, r"^- '[^'\\#]+'$", "group order entry %r" % s)

    def test_ends_with_one_match(self):
        self.assertEqual([r.kind for r in self.rules].count("MATCH"), 1)
        self.assertEqual(self.rules[-1].kind, "MATCH")

    def test_cidrs_are_networks_and_no_resolve(self):
        for line, r in self.indexed:
            if r.kind in rulesfile.CIDR_KINDS:
                self.assertIsNotNone(rulesfile.net(r.value), "line %d" % (line + 1))
                self.assertIn("no-resolve", r.options, "line %d %s would force a DNS lookup" % (line + 1, r.value))

    def test_asn_groups_also_have_cidrs(self):
        # Clash Mi on iOS drops IP-ASN and sing-box has no such rule, so a
        # group reached only by ASN is unreachable there.
        with_cidr = {r.target for r in self.rules if r.kind in rulesfile.CIDR_KINDS}
        for r in self.rules:
            if r.kind == "IP-ASN":
                self.assertIn(r.target, with_cidr, "IP-ASN,%s has no IP-CIDR beside it" % r.value)

    def test_sync_markers(self):
        with open(os.path.join(ROOT, "sources.json"), encoding="utf-8") as f:
            sources = json.load(f)
        groups = set(self.rf.group_order())
        for item in sources["upstream"]["lists"]:
            self.assertIn(item["group"], groups)
            self.assertGreaterEqual(self.rf.find_line("# @anchor " + item["path"]), 0, item["path"])
        for src in sources["official"]:
            self.assertIn(src["group"], groups)
            span = self.rf.block("official:" + src["id"])
            self.assertIsNotNone(span, src["id"])
            self.assertGreater(span[1], span[0] + 1, "official:%s is empty" % src["id"])
            for line in self.rf.lines[span[0] + 1:span[1]]:
                r = rulesfile.parse_rule(line)
                self.assertIsNotNone(r, "official:%s holds a non-rule line" % src["id"])
                self.assertEqual(r.target, src["group"])
                # Five inherited upstream rules carry host bits; a generated
                # block must not.
                written = rulesfile.split_fields(line.strip()[2:])[1]
                self.assertEqual(written.lower(), r.value, "official:%s: %s is not canonical" % (src["id"], written))

    def test_round_trip(self):
        with open(RULES, encoding="utf-8", newline="") as f:
            self.assertEqual(self.rf.text(), f.read())


if __name__ == "__main__":
    unittest.main()
