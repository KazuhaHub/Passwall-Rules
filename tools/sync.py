#!/usr/bin/env python3
"""Bring rules/default-rules.yaml up to date with its sources.

  sync.py official [--write]            address ranges published by the vendor
  sync.py upstream [--write] [--report] ACL4SSR lists, as a delta to review
  sync.py watch [--report]              vendor pages that are only compared

`official` rewrites the managed blocks (`# >>> official:<id>` ... `# <<<`).
`upstream` adds hosts no rule matches yet and drops rules the upstream removed
since the locked commit; anything that would change where an already-matched
host goes is left out and listed in the report. Nothing here chooses policy:
which group a list feeds is in sources.json.
"""

import argparse
import hashlib
import json
import os
import re
import sys
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rulesfile  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULES = os.path.join(ROOT, "rules", "default-rules.yaml")
SOURCES = os.path.join(ROOT, "sources.json")
LOCK = os.path.join(ROOT, "sources.lock.json")

MAX_BYTES = 8 << 20
CIDR_RE = re.compile(
    r"(?<![0-9A-Fa-f:.])("
    r"(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,7}(?::[0-9A-Fa-f]{1,4}){0,6}:?/\d{1,3}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,7}:/\d{1,3}"
    r")")


class SyncError(Exception):
    pass


def fetch(url):
    headers = {"User-Agent": "passwall-rules-sync"}
    token = os.environ.get("GH_TOKEN", "")
    if token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            body = resp.read(MAX_BYTES + 1)
            declared = resp.headers.get("Content-Length")
    except Exception as e:  # network errors of every kind end the run
        raise SyncError("fetch %s: %s" % (url, e))
    if len(body) > MAX_BYTES:
        raise SyncError("fetch %s: over %d bytes" % (url, MAX_BYTES))
    if declared is not None and declared.isdigit() and int(declared) != len(body):
        raise SyncError("fetch %s: got %d of %s bytes" % (url, len(body), declared))
    return body.decode("utf-8", errors="replace")


def load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def save_json(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2, sort_keys=True)
        f.write("\n")


def extract_cidrs(text, whole_lines=False):
    """Valid networks in the text, in order of first appearance.

    whole_lines keeps only ranges that stand alone on their line. A vendor
    page lists its ranges that way and mentions other ranges in prose (the
    Anthropic page names an outbound range while describing the inbound one).
    """
    out, seen = [], set()
    for line in text.split("\n"):
        for m in CIDR_RE.finditer(line):
            if whole_lines and line.strip().strip("`*- ") != m.group(1):
                continue
            n = rulesfile.net(m.group(1))
            if n is None or str(n) != m.group(1).lower():
                if whole_lines:
                    raise SyncError("%r is not a network in canonical form" % m.group(1))
                continue  # an address with a mask in running text
            if str(n) not in seen:
                seen.add(str(n))
                out.append(n)
    return out


def markdown_section(text, heading):
    """The body of the level-2 section with this heading."""
    lines, inside = [], False
    for line in text.split("\n"):
        if line.startswith("## "):
            inside = line[3:].strip() == heading
            continue
        if inside:
            lines.append(line)
    if not lines:
        raise SyncError("section %r not found" % heading)
    return "\n".join(lines)


def source_cidrs(src):
    text = fetch(src["url"])
    if src.get("section"):
        text = markdown_section(text, src["section"])
    nets = [n for n in extract_cidrs(text, src.get("whole_lines", False))
            if str(n) not in src.get("ignore", [])]
    if not nets:
        raise SyncError("%s: no address ranges found at %s" % (src["id"], src["url"]))
    return nets


# Limits on what a vendor page may put into the rules without a person reading
# it. A page that was tampered with, or that changed its layout, must not be
# able to send a large part of the address space to one group.
MIN_PREFIX = {4: 16, 6: 32}
MAX_NEW_RANGES = 8


def check_official(src, nets, before, other_nets, force=False):
    """Raise SyncError if these published ranges must not be applied."""
    sid = src["id"]
    for n in nets:
        if n.prefixlen < MIN_PREFIX[n.version]:
            raise SyncError("%s: %s is wider than a /%d" % (sid, n, MIN_PREFIX[n.version]))
        if not n.is_global:
            raise SyncError("%s: %s is not public address space" % (sid, n))
        for m, text in other_nets:
            if str(m) in src.get("allow_overlap", []):
                continue  # a deliberate exception carved out of a wider rule
            if m.version == n.version and (n.subnet_of(m) or m.subnet_of(n)):
                raise SyncError("%s: %s overlaps `%s`" % (sid, n, text))
    if force:
        return
    published = {str(n) for n in nets}
    gone = [c for c in before if c not in published]
    if before and len(gone) * 2 > len(before):
        raise SyncError("%s: %d of %d published ranges disappeared; check %s, then rerun "
                        "with --force" % (sid, len(gone), len(before), src["url"]))
    new = [c for c in published if c not in before]
    if before and len(new) > MAX_NEW_RANGES:
        raise SyncError("%s: %d new ranges in one update (limit %d); check %s, then rerun "
                        "with --force" % (sid, len(new), MAX_NEW_RANGES, src["url"]))


def cidr_rule(n, group):
    kind = "IP-CIDR6" if n.version == 6 else "IP-CIDR"
    return rulesfile.Rule(kind, str(n), group, ("no-resolve",))


# ---------------------------------------------------------------- official

def sync_official(args):
    sources = load_json(SOURCES)
    lock = load_json(LOCK)
    rf = rulesfile.RulesFile(RULES)
    changed = False
    failures = []
    for src in sources.get("official", []):
        block_id = "official:" + src["id"]
        span = rf.block(block_id)
        if span is None:
            raise SyncError("managed block %s is missing from the rules" % block_id)
        before = lock.setdefault("official", {}).get(src["id"], {}).get("ranges", [])
        start, end = span
        # Ranges a hand-written rule of the same group already covers stay out
        # of the block, so the block only ever holds what the vendor adds.
        outside = rulesfile.Matcher([(i, r) for i, r in rf.rules() if not start < i < end]).nets
        own = [n for _, r, n in outside if r.target == src["group"]]
        others = [(n, r.text()[2:]) for _, r, n in outside if r.target != src["group"]]
        # A source that cannot be read or fails a guard keeps its present
        # block; the other sources are still applied, and the run fails at
        # the end so that someone looks.
        try:
            nets = source_cidrs(src)
            check_official(src, nets, before, others, args.force)
        except SyncError as e:
            failures.append(str(e))
            continue
        published = sorted(str(n) for n in nets)
        lines = []
        for n in nets:
            if any(m.version == n.version and n.subnet_of(m) for m in own):
                continue
            lines.append(cidr_rule(n, src["group"]).text())
        if rf.lines[start + 1:end] != lines:
            rf.lines[start + 1:end] = lines
            changed = True
            print("official:%s block now has %d rule(s)" % (src["id"], len(lines)))
        if before != published:
            lock["official"][src["id"]] = {"ranges": published, "url": src["url"]}
            changed = True
    if changed and args.write:
        rf.save()
        save_json(LOCK, lock)
    print("official: %s" % ("changed" if changed else "no change"))
    for failure in failures:
        print("official: left as it was: %s" % failure, file=sys.stderr)
    return 1 if failures else 0


# ------------------------------------------------------------------- watch

def sync_watch(args):
    sources = load_json(SOURCES)
    rf = rulesfile.RulesFile(RULES)
    rules = [r for _, r in rf.rules()]
    report = []
    for src in sources.get("watch", []):
        published = {str(n) for n in source_cidrs(src)}
        ours = {r.value for r in rules
                if r.kind in rulesfile.CIDR_KINDS and r.target == src["group"]}
        missing, extra = sorted(published - ours), sorted(ours - published)
        if missing or extra:
            report.append("### %s\n\n%s\n" % (src["id"], src["url"]))
            if missing:
                report.append("Published but not in `%s`:\n\n%s\n" % (
                    src["group"], "\n".join("- `%s`" % c for c in missing)))
            if extra:
                report.append("In `%s` but no longer published:\n\n%s\n" % (
                    src["group"], "\n".join("- `%s`" % c for c in extra)))
    text = "\n".join(report)
    if args.report:
        with open(args.report, "w", encoding="utf-8") as f:
            f.write(text)
    print(text or "watch: every page matches the rules")
    return 0


# ---------------------------------------------------------------- upstream

def github_head(repo, branch):
    body = fetch("https://api.github.com/repos/%s/commits/%s" % (repo, branch))
    sha = json.loads(body).get("sha", "")
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise SyncError("could not read the head commit of %s" % repo)
    return sha


def upstream_list(repo, commit, path):
    text = fetch("https://raw.githubusercontent.com/%s/%s/%s" % (repo, commit, path))
    rules, seen, unsupported = [], set(), 0
    for line in text.split("\n"):
        r = rulesfile.parse_upstream_rule(line)
        if r is None:
            continue
        if r.kind not in rulesfile.SUPPORTED_KINDS or r.kind in ("MATCH", "AND"):
            unsupported += 1
            continue
        if r.key not in seen:
            seen.add(r.key)
            rules.append(r)
    return rules, unsupported


def sync_upstream(args):
    sources = load_json(SOURCES)
    lock = load_json(LOCK)
    up = sources["upstream"]
    repo = up["repo"]
    old = lock.get("upstream", {}).get("commit", "")
    new = args.commit or github_head(repo, up["branch"])
    rf = rulesfile.RulesFile(RULES)
    excluded = set()
    for line in open(os.path.join(ROOT, "overlay", "exclude.list"), encoding="utf-8"):
        r = rulesfile.parse_upstream_rule(line)
        if r is not None:
            excluded.add(r.key)

    added, removed, conflicts, pruned = [], [], [], []
    unsupported = handled = 0
    lists = []
    for item in up["lists"]:
        if rf.find_line("# @anchor %s" % item["path"]) < 0:
            raise SyncError("anchor for %s is missing from the rules" % item["path"])
        new_rules, skipped = upstream_list(repo, new, item["path"])
        unsupported += skipped
        old_rules = None
        if old and old != new:
            old_rules, _ = upstream_list(repo, old, item["path"])
        lists.append((item["path"], item["group"], new_rules, old_rules))

    def owned(pos, group):
        """Whether line pos sits in the section of an upstream list of this
        group. Only such lines may be removed or pruned: a hand-written rule
        elsewhere stays even when it repeats an upstream one."""
        for i in range(pos + 1, len(rf.lines)):
            line = rf.lines[i].strip()
            if line.startswith("# @anchor "):
                return anchors.get(line[len("# @anchor "):]) == group
        return False

    anchors = {path: group for path, group, _, _ in lists}

    # Rules the upstream dropped since the locked commit, judged per group so
    # that a rule moved between two lists of one group is not lost.
    still = {}
    for path, group, new_rules, _ in lists:
        still.setdefault(group, set()).update(r.key for r in new_rules)
    for path, group, _, old_rules in lists:
        for r in old_rules or []:
            if r.key in still[group]:
                continue
            for i, ours in rf.rules():
                if ours.key == r.key and ours.target == group and owned(i, group):
                    removed.append((path, ours.text()))
                    del rf.lines[i]
                    break

    for path, group, new_rules, old_rules in lists:
        anchor = "# @anchor %s" % path
        old_keys = None if old_rules is None else {r.key for r in old_rules}
        matcher = None
        for r in new_rules:
            if r.key in excluded:
                continue
            if matcher is None:  # rebuilt only after the rules changed
                at = rf.find_line(anchor)
                matcher = rulesfile.Matcher(rf.rules())
            r.target = group
            hits = matcher.matching(r)
            if hits:
                # A rule already decides this host. Where it differs from the
                # upstream's group that is this repository's choice, so it is
                # only worth a line when the upstream rule is new.
                other = [h for _, h in hits if h.target != group]
                if other:
                    handled += 1
                    if old_keys is not None and r.key not in old_keys:
                        conflicts.append((path, r.text(), "already matched by `%s`" % other[0].text()[2:]))
                continue
            later = [(q, h) for q, h in matcher.covered_by(r) if q > at]
            clash = [h for q, h in later if h.target != group or not owned(q, group)]
            if clash:
                conflicts.append((path, r.text(), "would take over `%s`" % clash[0].text()[2:]))
                continue
            # Upstream rules of the same group further down that the new rule
            # now covers could never match again: drop them.
            for q, h in sorted(later, key=lambda x: -x[0]):
                pruned.append((path, h.text()))
                del rf.lines[q]
            at = rf.find_line(anchor)
            rf.lines.insert(at, r.text())
            added.append((path, r.text()))
            matcher = None

    changed = bool(added or removed or pruned) or old != new
    report = ["Upstream `%s` %s → %s\n" % (repo, old[:12] or "(none)", new[:12]),
              "| | count |", "| --- | --- |",
              "| rules added | %d |" % len(added),
              "| rules removed (dropped upstream) | %d |" % len(removed),
              "| rules pruned (covered by an added rule) | %d |" % len(pruned),
              "| left out, needs a decision | %d |" % len(conflicts),
              "| upstream rules this repository routes to another group | %d |" % handled,
              "| upstream lines of an unsupported kind | %d |" % unsupported, ""]
    for title, rows in (("Added", added), ("Removed", removed), ("Pruned", pruned)):
        if rows:
            report.append("<details><summary>%s (%d)</summary>\n" % (title, len(rows)))
            report += ["- `%s` — %s" % (text[2:], os.path.basename(path)) for path, text in rows]
            report.append("\n</details>\n")
    if conflicts:
        report.append("<details><summary>Left out (%d)</summary>\n" % len(conflicts))
        report.append("Adding these would change where a host that a rule already matches goes. "
                      "Add the rule by hand, or list it in `overlay/exclude.list` to stop seeing it.\n")
        report += ["- `%s` — %s — %s" % (text[2:], os.path.basename(path), why)
                   for path, text, why in conflicts]
        report.append("\n</details>\n")
    text = "\n".join(report)
    if args.report:
        with open(args.report, "w", encoding="utf-8") as f:
            f.write(text)
    print("\n".join(report[:10]))
    if changed and args.write:
        rf.save()
        lock.setdefault("upstream", {})["commit"] = new
        lock["upstream"]["repo"] = repo
        save_json(LOCK, lock)
    print("upstream: %s" % ("changed" if changed else "no change"))
    return 0


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("mode", choices=["official", "upstream", "watch"])
    p.add_argument("--write", action="store_true", help="apply the result to the working tree")
    p.add_argument("--report", help="write a Markdown report to this file")
    p.add_argument("--commit", help="upstream commit to sync to (default: the branch head)")
    p.add_argument("--force", action="store_true", help="accept a source that lost most of its ranges")
    args = p.parse_args()
    try:
        return {"official": sync_official, "upstream": sync_upstream, "watch": sync_watch}[args.mode](args)
    except SyncError as e:
        print("error: %s" % e, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
