"""The published file names its own release, in the form the panel checks."""

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import rulesfile  # noqa: E402


def build(out, prev=None):
    cmd = [sys.executable, os.path.join(ROOT, "tools", "build.py"), "--out", out,
           "--released-at", "2026-01-01T00:00:00Z"]
    if prev:
        cmd += ["--prev", prev]
    return subprocess.run(cmd, capture_output=True, text=True).returncode


class BuildTest(unittest.TestCase):
    def test_published_rules_carry_a_true_stamp(self):
        with tempfile.TemporaryDirectory() as out:
            self.assertEqual(build(out), 0)
            index_path = os.path.join(out, "v1", "index.json")
            with open(index_path, encoding="utf-8") as f:
                index = json.load(f)
            path = os.path.join(out, "v1", index["file"])
            with open(path, "rb") as f:
                body = f.read()
            self.assertEqual(hashlib.sha256(body).hexdigest(), index["sha256"])
            self.assertEqual(len(body), index["size"])

            text = body.decode("utf-8")
            m = re.search(r"^official:\n  serial: (\d+)\n  content_sha256: ([0-9a-f]{64})\n"
                          r"  order_sha256: ([0-9a-f]{64})\nproxy_group_order:\n", text, re.M)
            self.assertIsNotNone(m, "no official block right above proxy_group_order")
            published = rulesfile.RulesFile(path)
            order = published.group_order()
            self.assertEqual(int(m.group(1)), index["serial"])
            self.assertEqual(m.group(2), published.content_sha256())
            self.assertEqual(m.group(2), index["content_sha256"])
            self.assertEqual(m.group(3), hashlib.sha256("\n".join(order).encode("utf-8")).hexdigest())
            self.assertEqual(m.group(3), index["order_sha256"])
            # The stamp is the only difference from the source.
            source = rulesfile.RulesFile(os.path.join(ROOT, "rules", "default-rules.yaml"))
            self.assertEqual(published.lines, source.lines)
            self.assertEqual(order, source.group_order())

            # Unchanged rules publish nothing, whatever the serial in the file.
            self.assertEqual(build(out, index_path), 3)

            # An index from before stamps is republished once, one serial on.
            del index["source_sha256"]
            index["serial"] = 41
            with open(index_path, "w", encoding="utf-8") as f:
                json.dump(index, f)
            self.assertEqual(build(out, index_path), 0)
            with open(index_path, encoding="utf-8") as f:
                self.assertEqual(json.load(f)["serial"], 42)
            with open(os.path.join(out, "v1", "default-rules.yaml"), encoding="utf-8") as f:
                self.assertIn("official:\n  serial: 42\n", f.read())


if __name__ == "__main__":
    unittest.main()
