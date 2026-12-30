#!/usr/bin/env python3
"""Write the published bundle for the current rules.

  build.py --out DIR [--prev DIR/v1/index.json]

Emits DIR/v1/index.json, DIR/v1/default-rules.yaml and an immutable copy under
DIR/v1/archive/. The serial goes up by one whenever the rules differ from the
previous index; an unchanged file republishes nothing (exit code 3).

The published file is the source plus an `official` block that names the
release: its serial and the digests of its rules and of its group order. The
panel compares those digests with the file it has installed to tell official
rules from edited ones, so the definitions here and there must agree:
content_sha256 is the SHA-256 of the `content` block as a YAML parser returns
it, order_sha256 that of the group names joined by a line feed.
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
    # The published file carries its serial, so "unchanged" is judged on the
    # source. An index from before stamps has no source digest and is
    # republished once.
    source_sha = hashlib.sha256(rf.text().encode("utf-8")).hexdigest()
    serial = 1
    if args.prev and os.path.exists(args.prev):
        with open(args.prev, encoding="utf-8") as f:
            prev = json.load(f)
        if prev.get("source_sha256") == source_sha:
            print("rules unchanged since serial %d" % prev["serial"])
            return 3
        serial = int(prev["serial"]) + 1
    # Both would publish a file the panel refuses: a parser drops blank lines
    # at the end of the block, so the digest here would not be the one it
    # computes; and a second `official` key is not valid YAML.
    if not rf.lines or not rf.lines[-1].strip():
        print("the rules end with a blank line", file=sys.stderr)
        return 1
    if any(line.startswith("official:") for line in rf.header):
        print("the source already has an `official` block; it is added on publishing", file=sys.stderr)
        return 1
    order = rf.group_order()
    order_sha = hashlib.sha256("\n".join(order).encode("utf-8")).hexdigest()
    at = rf.header.index("proxy_group_order:")
    header = rf.header[:at] + [
        "# Which official release these rules are. Written when the rules are",
        "# published; the panel reads it to tell official rules from edited ones,",
        "# so do not change it by hand.",
        "official:",
        "  serial: %d" % serial,
        "  content_sha256: %s" % rf.content_sha256(),
        "  order_sha256: %s" % order_sha,
    ] + rf.header[at:]
    body = ("\n".join(header + [rulesfile.INDENT + line if line else "" for line in rf.lines]) + "\n").encode("utf-8")
    sha = hashlib.sha256(body).hexdigest()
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
        "source_sha256": source_sha,
        # SHA-256 of the `content` block scalar as a YAML parser returns it
        # (LF line endings, one trailing newline).
        "content_sha256": rf.content_sha256(),
        "rules": len(rf.rules()),
        "order_sha256": order_sha,
        "proxy_group_order": order,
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
