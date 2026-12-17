#!/usr/bin/env python3
"""detection_rule_runner.py - offline test of one detection rule against synthetic events.

Loads one rule (JSON, or a small Sigma-style YAML subset) and tests it against
event files marked as positive (must alert) or negative (must stay quiet).
Writes a plain ASCII pass/fail matrix. Reads files only; never connects to a
SIEM or to a network. Standard library only.
"""
import argparse
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone

VERSION = "0.1.0"
MODIFIERS = ("contains", "startswith", "endswith")
TOP_KEYS = ("title", "id", "status", "description", "logsource", "detection")
MISSING = object()


class RuleError(Exception):
    """An input, rule or fixture error (exit code 2)."""


def to_text(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


def wildcard_regex(pattern):
    parts = [re.escape(p) for p in to_text(pattern).casefold().split("*")]
    return re.compile("^" + ".*".join(parts) + "$", re.S)


# ---------------------------------------------------------------- YAML subset
def strip_comment(line):
    out, quote = [], None
    for i, ch in enumerate(line):
        if quote:
            out.append(ch)
            if ch == quote and not (quote == "'" and line[i + 1:i + 2] == "'"):
                quote = None
        elif ch in "'\"" and (not out or out[-1] in " :-[{"):
            quote = ch
            out.append(ch)
        elif ch == "#" and (not out or out[-1] in " \t"):
            break
        else:
            out.append(ch)
    return "".join(out).rstrip()


def scalar(text, lineno):
    text = text.strip()
    if text[:1] in ("{", "["):
        raise RuleError("line %d: flow maps and flow lists are not supported" % lineno)
    if text[:1] in ("|", ">"):
        raise RuleError("line %d: multi-line scalars are not supported" % lineno)
    if text[:1] in ("&", "!"):
        raise RuleError("line %d: anchors and tags are not supported" % lineno)
    if text[:2] == "<<":
        raise RuleError("line %d: merge keys are not supported" % lineno)
    if text[:1] == '"':
        if len(text) < 2 or text[-1] != '"':
            raise RuleError("line %d: unterminated quoted string" % lineno)
        try:
            return json.loads(text)
        except ValueError:
            raise RuleError("line %d: bad double-quoted string" % lineno)
    if text[:1] == "'":
        if len(text) < 2 or text[-1] != "'" or len(text.replace("''", "")) % 2 == 0:
            raise RuleError("line %d: unterminated quoted string" % lineno)
        return text[1:-1].replace("''", "'")
    low = text.lower()
    if low in ("", "null", "~"):
        return None
    if low in ("true", "false"):
        return low == "true"
    if re.fullmatch(r"[-+]?\d+", text):
        return int(text)
    if re.fullmatch(r"[-+]?(\d+\.\d*|\.\d+)", text):
        return float(text)
    return text


def split_key(text, lineno):
    quote = None
    for i, ch in enumerate(text):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "'\"" and i == 0:
            quote = ch
        elif ch == ":" and (i + 1 == len(text) or text[i + 1] == " "):
            key = text[:i].strip()
            if key[:1] in "'\"":
                key = scalar(key, lineno)
            return str(key), text[i + 1:].strip()
    return None


def is_item(text):
    return text == "-" or text.startswith("- ")


class YamlLines:
    def __init__(self, text):
        self.lines = []
        for n, raw in enumerate(text.splitlines(), 1):
            if "\t" in raw[:len(raw) - len(raw.lstrip())]:
                raise RuleError("line %d: tabs are not allowed for indentation" % n)
            line = strip_comment(raw)
            if line.strip() in ("---", "...", ""):
                continue
            self.lines.append((len(line) - len(line.lstrip(" ")), line.strip(), n))
        self.pos = 0

    def peek(self):
        return self.lines[self.pos] if self.pos < len(self.lines) else None

    def node(self, indent):
        cur = self.peek()
        if cur is None or cur[0] < indent:
            return None
        if cur[0] > indent:
            raise RuleError("line %d: unexpected indentation" % cur[2])
        return self.seq(indent) if is_item(cur[1]) else self.map(indent)

    def value_after(self, rest, indent, lineno):
        if rest:
            return scalar(rest, lineno)
        nxt = self.peek()
        if nxt is not None and (nxt[0] > indent or (nxt[0] == indent and is_item(nxt[1]))):
            return self.node(nxt[0])
        return None

    def map(self, indent):
        result = {}
        while True:
            cur = self.peek()
            if cur is None or cur[0] < indent:
                return result
            ind, text, n = cur
            if ind > indent:
                raise RuleError("line %d: unexpected indentation" % n)
            if is_item(text):
                raise RuleError("line %d: list item inside a map" % n)
            kv = split_key(text, n)
            if kv is None:
                raise RuleError("line %d: expected 'key: value'" % n)
            key, rest = kv
            if key in result:
                raise RuleError("line %d: duplicate key '%s'" % (n, key))
            self.pos += 1
            result[key] = self.value_after(rest, indent, n)

    def seq(self, indent):
        result = []
        while True:
            cur = self.peek()
            if cur is None or cur[0] < indent or not is_item(cur[1]):
                if cur is not None and cur[0] == indent:
                    raise RuleError("line %d: map entry inside a list" % cur[2])
                return result
            ind, text, n = cur
            if ind > indent:
                raise RuleError("line %d: unexpected indentation" % n)
            rest = text[1:].strip()
            self.pos += 1
            if not rest:
                result.append(self.value_after("", indent, n))
            elif split_key(rest, n) is not None:
                col = ind + 1 + (len(text[1:]) - len(text[1:].lstrip(" ")))
                key, val = split_key(rest, n)
                item = {key: self.value_after(val, col, n)}
                nxt = self.peek()
                if nxt is not None and nxt[0] >= col:
                    more = self.map(col) if nxt[0] == col else self.node(nxt[0])
                    if isinstance(more, dict):
                        for k, v in more.items():
                            if k in item:
                                raise RuleError("line %d: duplicate key '%s'" % (n, k))
                            item[k] = v
                    elif nxt[0] > col:
                        raise RuleError("line %d: unexpected content after list item" % n)
                result.append(item)
            else:
                result.append(scalar(rest, n))


def parse_yaml(text):
    yl = YamlLines(text)
    if yl.peek() is None:
        raise RuleError("the rule file is empty")
    if yl.peek()[0] != 0:
        raise RuleError("line %d: the top level must not be indented" % yl.peek()[2])
    doc = yl.node(0)
    if yl.peek() is not None:
        raise RuleError("line %d: unexpected content" % yl.peek()[2])
    if not isinstance(doc, dict):
        raise RuleError("the rule must be a map at the top level")
    return doc


# ------------------------------------------------------------------- matching
def get_field(event, path):
    if isinstance(event, dict) and path in event:
        return event[path]
    cur = event
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return MISSING
    return cur


def value_matches(actual, expected, modifier):
    if expected is None:
        return actual is MISSING or actual is None
    if actual is MISSING or actual is None:
        return False
    values = actual if isinstance(actual, list) else [actual]
    for v in values:
        if isinstance(v, (dict, list)):
            continue
        a = to_text(v).casefold()
        e = to_text(expected).casefold()
        if modifier is None:
            if wildcard_regex(expected).match(a) or a == e:
                return True
        else:
            rx = ".*".join(re.escape(p) for p in e.split("*"))
            if modifier == "contains" and re.search(rx, a, re.S):
                return True
            if modifier == "startswith" and re.match("(?s:" + rx + ")", a):
                return True
            if modifier == "endswith" and re.search("(?s:" + rx + ")$", a):
                return True
    return False


def check_expected(v, where):
    if isinstance(v, (dict,)):
        raise RuleError("%s: a field value must not be a map" % where)
    for x in (v if isinstance(v, list) else [v]):
        if isinstance(x, (dict, list)):
            raise RuleError("%s: nested lists are not supported" % where)


def parse_field(key, where):
    parts = key.split("|")
    if len(parts) > 2:
        raise RuleError("%s: chained modifiers are not supported: '%s'" % (where, key))
    if len(parts) == 2 and parts[1] not in MODIFIERS:
        raise RuleError("%s: unsupported modifier '%s' in '%s'" % (where, parts[1], key))
    if not parts[0]:
        raise RuleError("%s: empty field name" % where)
    return parts[0], (parts[1] if len(parts) == 2 else None)


class Selection:
    def __init__(self, name, body):
        self.name = name
        self.maps = []
        maps = body if isinstance(body, list) else [body]
        if not maps:
            raise RuleError("selection '%s' is empty" % name)
        for m in maps:
            if not isinstance(m, dict) or not m:
                raise RuleError("selection '%s' must be a map of field to value" % name)
            fields = []
            for k, v in m.items():
                field, mod = parse_field(str(k), "selection '%s'" % name)
                check_expected(v, "selection '%s', field '%s'" % (name, k))
                fields.append((field, mod, v))
            self.maps.append(fields)

    def matches(self, event):
        for m in self.maps:
            ok = True
            for field, mod, expected in m:
                actual = get_field(event, field)
                alts = expected if isinstance(expected, list) else [expected]
                if not alts or not any(value_matches(actual, e, mod) for e in alts):
                    ok = False
                    break
            if ok:
                return True
        return False


# ------------------------------------------------------------------ condition
TOKEN = re.compile(r"\s*(\(|\)|[^\s()]+)")


class Condition:
    def __init__(self, text, names):
        if not isinstance(text, str) or not text.strip():
            raise RuleError("the condition is missing or is not a string")
        self.names = names
        self.tokens = TOKEN.findall(text)
        self.pos = 0
        self.text = text
        self.tree = self.or_expr()
        if self.pos != len(self.tokens):
            raise RuleError("unsupported condition '%s'" % text)

    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self):
        t = self.peek()
        self.pos += 1
        return t

    def or_expr(self):
        node = self.and_expr()
        while self.peek() == "or":
            self.take()
            node = ("or", node, self.and_expr())
        return node

    def and_expr(self):
        node = self.not_expr()
        while self.peek() == "and":
            self.take()
            node = ("and", node, self.not_expr())
        return node

    def not_expr(self):
        if self.peek() == "not":
            self.take()
            return ("not", self.not_expr())
        return self.atom()

    def atom(self):
        t = self.take()
        if t is None:
            raise RuleError("unsupported condition '%s': unexpected end" % self.text)
        if t == "(":
            node = self.or_expr()
            if self.take() != ")":
                raise RuleError("unsupported condition '%s': missing ')'" % self.text)
            return node
        if t in ("1", "all"):
            if self.take() != "of":
                raise RuleError("unsupported condition '%s'" % self.text)
            pat = self.take()
            if pat is None or pat in ("and", "or", "not", ")"):
                raise RuleError("unsupported condition '%s'" % self.text)
            if pat != "them" and not re.fullmatch(r"[A-Za-z0-9_]+\*", pat):
                raise RuleError("unsupported condition '%s': use 'of them' or 'of name*'" % self.text)
            prefix = "" if pat == "them" else pat[:-1]
            group = [n for n in self.names if n.startswith(prefix)]
            if not group:
                raise RuleError("condition '%s': no selection matches '%s'" % (self.text, pat))
            return ("quant", t, group)
        if t in (")", "and", "or") or t.startswith("*"):
            raise RuleError("unsupported condition '%s'" % self.text)
        if t not in self.names:
            raise RuleError("condition '%s': unknown selection '%s'" % (self.text, t))
        return ("sel", t)

    def evaluate(self, matched):
        def ev(n):
            if n[0] == "sel":
                return n[1] in matched
            if n[0] == "not":
                return not ev(n[1])
            if n[0] == "and":
                return ev(n[1]) and ev(n[2])
            if n[0] == "or":
                return ev(n[1]) or ev(n[2])
            hits = sum(1 for g in n[2] if g in matched)
            return hits >= 1 if n[1] == "1" else hits == len(n[2])
        return ev(self.tree)


# ----------------------------------------------------------------------- rule
class Rule:
    def __init__(self, doc, fmt):
        if not isinstance(doc, dict):
            raise RuleError("the rule must be a map at the top level")
        det = doc.get("detection")
        if not isinstance(det, dict) or not det:
            raise RuleError("the rule has no 'detection' map")
        if "condition" not in det:
            raise RuleError("the detection has no 'condition'")
        self.selections = {}
        for name, body in det.items():
            if name == "condition":
                continue
            self.selections[str(name)] = Selection(str(name), body)
        if not self.selections:
            raise RuleError("the detection has no selections")
        cond = det["condition"]
        if isinstance(cond, list):
            raise RuleError("a list of conditions is not supported")
        self.condition = Condition(cond, list(self.selections))
        self.title = doc.get("title", "")
        self.format = fmt

    def matched(self, event):
        return [n for n, s in self.selections.items() if s.matches(event)]

    def alerts(self, event):
        hits = self.matched(event)
        return self.condition.evaluate(set(hits)), hits


def load_rule(path):
    ext = os.path.splitext(path)[1].lower()
    if ext not in (".json", ".yml", ".yaml"):
        raise RuleError("the rule file must end in .json, .yml or .yaml")
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
    except OSError as exc:
        raise RuleError("cannot read the rule file: %s" % exc.strerror)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise RuleError("the rule file is not UTF-8 text")
    if ext == ".json":
        def no_dupes(pairs):
            d = {}
            for k, v in pairs:
                if k in d:
                    raise RuleError("duplicate key '%s' in the rule" % k)
                d[k] = v
            return d
        try:
            doc = json.loads(text, object_pairs_hook=no_dupes)
        except ValueError as exc:
            raise RuleError("the rule is not valid JSON: %s" % exc)
        fmt = "json"
    else:
        doc = parse_yaml(text)
        fmt = "yaml"
    return Rule(doc, fmt), hashlib.sha256(raw).hexdigest()


def load_events(events_dir, rule_name):
    base = events_dir
    if not os.path.isdir(base):
        raise RuleError("the events folder does not exist: %s" % base)
    if not (os.path.isdir(os.path.join(base, "positive")) or
            os.path.isdir(os.path.join(base, "negative"))):
        base = os.path.join(events_dir, rule_name)
    rows = []
    for kind in ("positive", "negative"):
        d = os.path.join(base, kind)
        if not os.path.isdir(d):
            continue
        for fn in sorted(os.listdir(d)):
            if not fn.endswith(".json"):
                continue
            path = os.path.join(d, fn)
            try:
                with open(path, encoding="utf-8") as fh:
                    ev = json.load(fh)
            except (OSError, ValueError, UnicodeDecodeError) as exc:
                raise RuleError("cannot read event file %s/%s: %s" % (kind, fn, exc))
            if not isinstance(ev, dict):
                raise RuleError("event file %s/%s must hold one JSON object" % (kind, fn))
            rows.append((kind + "/" + fn, "ALERT" if kind == "positive" else "QUIET", ev))
    if not rows:
        raise RuleError("no event files found in %s (expected positive/*.json and negative/*.json)"
                        % base)
    return rows


def render(rule_path, sha, rule, rows):
    out = []
    results = []
    for name, expected, ev in rows:
        alert, hits = rule.alerts(ev)
        actual = "ALERT" if alert else "QUIET"
        results.append((name, expected, actual, "PASS" if actual == expected else "FAIL", hits))
    width = max([len("file")] + [len(r[0]) for r in results])
    out.append("DETECTION RULE RUNNER - TEST MATRIX")
    out.append("=" * 35)
    out.append("rule file:      %s" % os.path.basename(rule_path))
    out.append("rule SHA-256:   %s" % sha)
    out.append("rule title:     %s" % to_text(rule.title))
    out.append("rule format:    %s" % rule.format)
    out.append("run time (UTC): %s" % datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    out.append("script version: %s" % VERSION)
    out.append("")
    out.append("%-*s  %-8s  %-6s  %s" % (width, "file", "expected", "actual", "result"))
    out.append("%-*s  %-8s  %-6s  %s" % (width, "-" * 4, "-" * 8, "-" * 6, "-" * 6))
    for name, expected, actual, res, _ in results:
        out.append("%-*s  %-8s  %-6s  %s" % (width, name, expected, actual, res))
    out.append("")
    out.append("summary:")
    for kind, label in (("ALERT", "positive"), ("QUIET", "negative")):
        p = sum(1 for r in results if r[1] == kind and r[3] == "PASS")
        f = sum(1 for r in results if r[1] == kind and r[3] == "FAIL")
        out.append("  %-8s events: %d PASS, %d FAIL" % (label, p, f))
    tp = sum(1 for r in results if r[3] == "PASS")
    out.append("  %-8s        %d PASS, %d FAIL" % ("total", tp, len(results) - tp))
    out.append("")
    out.append("failed:")
    failed = [r for r in results if r[3] == "FAIL"]
    if not failed:
        out.append("  none")
    for name, expected, actual, _, hits in failed:
        out.append("  %s: expected %s, actual %s; matched selections: %s"
                   % (name, expected, actual, ", ".join(hits) if hits else "none"))
    text = "\n".join(out) + "\n"
    return text.encode("ascii", "replace").decode("ascii"), len(results) - tp


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Test one detection rule against synthetic positive and negative events.")
    ap.add_argument("--rule", required=True, help="rule file (.json, .yml or .yaml)")
    ap.add_argument("--events", help="fixture folder (default: fixtures/ next to the rule, "
                                     "then fixtures/ in the parent folder)")
    ap.add_argument("--output", help="matrix file (default: standard output)")
    ap.add_argument("--version", action="version", version=VERSION)
    args = ap.parse_args(argv)
    try:
        rule, sha = load_rule(args.rule)
        rule_dir = os.path.dirname(os.path.abspath(args.rule))
        if args.events:
            events = args.events
        else:
            events = os.path.join(rule_dir, "fixtures")
            parent = os.path.join(os.path.dirname(rule_dir), "fixtures")
            if not os.path.isdir(events) and os.path.isdir(parent):
                events = parent
        name = os.path.splitext(os.path.basename(args.rule))[0]
        rows = load_events(events, name)
        text, fails = render(args.rule, sha, rule, rows)
        if args.output:
            try:
                with open(args.output, "w", encoding="ascii", newline="\n") as fh:
                    fh.write(text)
            except OSError as exc:
                raise RuleError("cannot write the output file: %s" % exc.strerror)
        else:
            sys.stdout.write(text)
    except RuleError as exc:
        sys.stderr.write("error: %s\n" % exc)
        return 2
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
