#!/usr/bin/env python3
"""Write the published bundle for the current rules.

  build.py --out DIR [--prev DIR/v1/index.json]

Emits DIR/v1/index.json, DIR/v1/default-rules.yaml and an immutable copy under
DIR/v1/archive/. The serial goes up by one whenever the rules differ from the
previous index; an unchanged file republishes nothing (exit code 3).
"""

import argparse
import hashlib
import json
import os
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rulesfile  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULES = os.path.join(ROOT, "rules", "default-rules.yaml")
FORMAT = 1


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", required=True)
    p.add_argument("--prev", help="index.json of the last published bundle")
    p.add_argument("--released-at", required=True, help="RFC 3339 time to record")
    args = p.parse_args()

    rf = rulesfile.RulesFile(RULES)
    body = rf.text().encode("utf-8")
    sha = hashlib.sha256(body).hexdigest()
    serial = 1
    if args.prev and os.path.exists(args.prev):
        with open(args.prev, encoding="utf-8") as f:
            prev = json.load(f)
        if prev.get("sha256") == sha:
            print("rules unchanged since serial %d" % prev["serial"])
            return 3
        serial = int(prev["serial"]) + 1
    with open(os.path.join(ROOT, "sources.lock.json"), encoding="utf-8") as f:
        lock = json.load(f)

    base = os.path.join(args.out, "v%d" % FORMAT)
    archive = "archive/default-rules-%d.yaml" % serial
    os.makedirs(os.path.join(base, "archive"), exist_ok=True)
    with open(os.path.join(base, "default-rules.yaml"), "wb") as f:
        f.write(body)
    shutil.copyfile(os.path.join(base, "default-rules.yaml"), os.path.join(base, archive))
    index = {
        "format": FORMAT,
        "serial": serial,
        "released_at": args.released_at,
        "file": archive,
        "size": len(body),
        "sha256": sha,
        # SHA-256 of the `content` block scalar as a YAML parser returns it
        # (LF line endings, one trailing newline).
        "content_sha256": rf.content_sha256(),
        "rules": len(rf.rules()),
        "proxy_group_order": rf.group_order(),
        "sources": {
            "upstream": lock.get("upstream", {}),
            "official": sorted(lock.get("official", {})),
        },
    }
    with open(os.path.join(base, "index.json"), "w", encoding="utf-8") as f:
        json.dump(index, f, ensure_ascii=False, indent=2)
        f.write("\n")
    print("serial %d, %d rules, sha256 %s" % (serial, index["rules"], sha))
    return 0


if __name__ == "__main__":
    sys.exit(main())
