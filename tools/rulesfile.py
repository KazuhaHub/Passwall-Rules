"""Read, query and rewrite rules/default-rules.yaml as text.

The file is a Passwall-Sub-Panel rule set: a few top-level YAML keys, a
`proxy_group_order` list and a `content: |` block scalar holding one Mihomo
rule per line. Everything here works on lines, so comments and ordering are
kept exactly and no YAML library is needed.
"""

import hashlib
import ipaddress

INDENT = "  "
OPTIONS = {"no-resolve", "src"}
BUILTIN_TARGETS = {"DIRECT", "REJECT", "REJECT-DROP", "PASS"}
DOMAIN_KINDS = {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD"}
CIDR_KINDS = {"IP-CIDR", "IP-CIDR6"}
# Rule kinds the panel can render for every client it supports.
SUPPORTED_KINDS = DOMAIN_KINDS | CIDR_KINDS | {
    "IP-ASN", "GEOSITE", "GEOIP", "PROCESS-NAME", "NETWORK", "DST-PORT",
    "AND", "MATCH",
}


class Rule:
    __slots__ = ("kind", "value", "target", "options")

    def __init__(self, kind, value, target, options=()):
        self.kind = kind
        self.value = value
        self.target = target
        self.options = tuple(options)

    @property
    def key(self):
        return (self.kind, self.value)

    def text(self):
        if self.kind == "MATCH":
            return "- MATCH," + self.target
        return "- " + ",".join((self.kind, self.value, self.target) + self.options)

    def __repr__(self):
        return self.text()


def split_fields(body):
    """Split on commas outside parentheses (AND,((A,b),(C,d)),target)."""
    fields, depth, start = [], 0, 0
    for i, ch in enumerate(body):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "," and depth == 0:
            fields.append(body[start:i])
            start = i + 1
    fields.append(body[start:])
    return [f.strip() for f in fields]


def normalize_value(kind, value):
    if kind in DOMAIN_KINDS:
        return value.lower()
    if kind in CIDR_KINDS:
        try:
            return str(ipaddress.ip_network(value, strict=False))
        except ValueError:
            return value
    return value


def parse_rule(line):
    """Parse one content line. Returns None for blanks and comments."""
    s = line.strip()
    if not s.startswith("- "):
        return None
    fields = split_fields(s[2:])
    kind = fields[0]
    if kind == "MATCH":
        return Rule("MATCH", "", fields[1] if len(fields) > 1 else "")
    if len(fields) < 3:
        return Rule(kind, fields[1] if len(fields) > 1 else "", "")
    return Rule(kind, normalize_value(kind, fields[1]), fields[2], fields[3:])


def parse_upstream_rule(line):
    """Parse a line of an upstream .list file (no target): kind,value[,opt]."""
    s = line.strip()
    if not s or s.startswith("#") or s.startswith("//"):
        return None
    fields = split_fields(s)
    if len(fields) < 2:
        return None
    kind = fields[0].upper()
    options = tuple(o for o in fields[2:] if o in OPTIONS)
    return Rule(kind, normalize_value(kind, fields[1]), "", options)


class RulesFile:
    def __init__(self, path):
        self.path = path
        with open(path, encoding="utf-8", newline="") as f:
            text = f.read()
        if "\r" in text:
            raise ValueError("%s has CR line endings" % path)
        lines = text.split("\n")
        if lines and lines[-1] == "":
            lines.pop()
        try:
            at = lines.index("content: |")
        except ValueError:
            raise ValueError("%s has no 'content: |' block" % path)
        self.header = lines[: at + 1]
        self.lines = []
        for n, line in enumerate(lines[at + 1:], at + 2):
            if line == "":
                self.lines.append("")
            elif line.startswith(INDENT):
                self.lines.append(line[len(INDENT):])
            else:
                raise ValueError("%s:%d is outside the content block" % (path, n))

    # -- header ---------------------------------------------------------
    def group_order(self):
        groups, inside = [], False
        for line in self.header:
            if line.startswith("proxy_group_order:"):
                inside = True
                continue
            if inside:
                s = line.strip()
                if s.startswith("- "):
                    groups.append(s[2:].strip().strip("'\""))
                elif s and not s.startswith("#"):
                    inside = False
        return groups

    # -- content --------------------------------------------------------
    def rules(self):
        """[(line index, Rule)] in order."""
        out = []
        for i, line in enumerate(self.lines):
            r = parse_rule(line)
            if r is not None:
                out.append((i, r))
        return out

    def find_line(self, text):
        for i, line in enumerate(self.lines):
            if line.strip() == text:
                return i
        return -1

    def block(self, block_id):
        """(start, end) line indexes of a managed block's markers, or None."""
        start = self.find_line("# >>> " + block_id)
        end = self.find_line("# <<< " + block_id)
        if start < 0 or end < 0 or end < start:
            return None
        return start, end

    def content_text(self):
        """The block scalar's value as a YAML parser returns it."""
        return "\n".join(self.lines) + "\n"

    def content_sha256(self):
        return hashlib.sha256(self.content_text().encode("utf-8")).hexdigest()

    def text(self):
        body = [INDENT + line if line else "" for line in self.lines]
        return "\n".join(self.header + body) + "\n"

    def save(self):
        with open(self.path, "w", encoding="utf-8", newline="") as f:
            f.write(self.text())


def net(value):
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None


class Matcher:
    """Answers "which existing rules already match this value?"."""

    def __init__(self, rules):
        self.exact = {}      # DOMAIN value -> (pos, rule)
        self.suffix = {}     # DOMAIN-SUFFIX value -> (pos, rule)
        self.keywords = []   # (pos, rule)
        self.nets = []       # (pos, rule, network)
        self.other = {}      # (kind, value) -> (pos, rule)
        self.domains = []    # (pos, rule) for DOMAIN and DOMAIN-SUFFIX
        for pos, r in rules:
            if r.kind == "DOMAIN":
                self.exact.setdefault(r.value, (pos, r))
                self.domains.append((pos, r))
            elif r.kind == "DOMAIN-SUFFIX":
                self.suffix.setdefault(r.value, (pos, r))
                self.domains.append((pos, r))
            elif r.kind == "DOMAIN-KEYWORD":
                self.keywords.append((pos, r))
            elif r.kind in CIDR_KINDS:
                n = net(r.value)
                if n is not None:
                    self.nets.append((pos, r, n))
            else:
                self.other.setdefault(r.key, (pos, r))

    def matching(self, rule):
        """Existing rules that already match everything `rule` would."""
        hits = []
        v = rule.value
        if rule.kind in ("DOMAIN", "DOMAIN-SUFFIX"):
            if rule.kind == "DOMAIN" and v in self.exact:
                hits.append(self.exact[v])
            parts = v.split(".")
            for j in range(len(parts)):
                hit = self.suffix.get(".".join(parts[j:]))
                if hit:
                    hits.append(hit)
            hits += [(p, k) for p, k in self.keywords if k.value in v]
        elif rule.kind == "DOMAIN-KEYWORD":
            hits += [(p, k) for p, k in self.keywords if k.value in v]
        elif rule.kind in CIDR_KINDS:
            n = net(v)
            if n is not None:
                hits += [(p, r) for p, r, m in self.nets
                         if m.version == n.version and n.subnet_of(m)]
        else:
            hit = self.other.get(rule.key)
            if hit:
                hits.append(hit)
        return hits

    def covered_by(self, rule):
        """Existing rules that `rule` would match in full (narrower ones)."""
        hits = []
        v = rule.value
        if rule.kind == "DOMAIN-SUFFIX":
            tail = "." + v
            hits += [(p, r) for p, r in self.domains
                     if r.value == v or r.value.endswith(tail)]
        elif rule.kind == "DOMAIN-KEYWORD":
            hits += [(p, r) for p, r in self.domains if v in r.value]
            hits += [(p, r) for p, r in self.keywords if v in r.value]
        elif rule.kind in CIDR_KINDS:
            n = net(v)
            if n is not None:
                hits += [(p, r) for p, r, m in self.nets
                         if m.version == n.version and m.subnet_of(n)]
        return hits
