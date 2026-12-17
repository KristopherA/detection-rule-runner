"""Synthetic tests for detection_rule_runner.py."""
import contextlib
import io
import json
import os
import re
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import detection_rule_runner as drr  # noqa: E402

SCRIPT = os.path.join(ROOT, "detection_rule_runner.py")
RULES = os.path.join(ROOT, "rules")
FIXTURES = os.path.join(ROOT, "fixtures")


def run(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = drr.main(list(args))
        except SystemExit as exc:
            code = exc.code
    return code, out.getvalue(), err.getvalue()


def rule_from_yaml(text):
    return drr.Rule(drr.parse_yaml(text), "yaml")


def alert(rule, event):
    return rule.alerts(event)[0]


class TempRules(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="drr-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        shutil.copytree(FIXTURES, os.path.join(self.tmp, "fixtures"))

    def rule(self, name, text):
        path = os.path.join(self.tmp, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path


class TestLoaders(unittest.TestCase):
    def test_json_loader(self):
        rule, sha = drr.load_rule(os.path.join(RULES, "failed-logon-burst.json"))
        self.assertEqual(rule.format, "json")
        self.assertEqual(len(sha), 64)
        self.assertEqual(sorted(rule.selections), ["filter", "selection"])

    def test_yaml_subset(self):
        doc = drr.parse_yaml("---\n# comment\ntitle: 'It''s'  # tail\nlogsource:\n"
                             "  product: test\ndetection:\n  selection:\n    a: \"q # x\"\n"
                             "    b:\n      - 1\n      - 2.5\n      - true\n      - null\n"
                             "  condition: selection\n")
        self.assertEqual(doc["title"], "It's")
        self.assertEqual(doc["logsource"], {"product": "test"})
        sel = doc["detection"]["selection"]
        self.assertEqual(sel["a"], "q # x")
        self.assertEqual(sel["b"], [1, 2.5, True, None])

    def test_yaml_list_of_maps(self):
        doc = drr.parse_yaml("detection:\n  selection:\n    - a: 1\n      b: 2\n    - c: 3\n"
                             "  condition: selection\n")
        self.assertEqual(doc["detection"]["selection"], [{"a": 1, "b": 2}, {"c": 3}])


class TestMatching(unittest.TestCase):
    def sel(self, body, event):
        return drr.Selection("selection", body).matches(event)

    def test_equals_ignores_case(self):
        self.assertTrue(self.sel({"user": "Alice"}, {"user": "ALICE"}))
        self.assertFalse(self.sel({"user": "Alice"}, {"user": "bob"}))

    def test_contains_startswith_endswith(self):
        self.assertTrue(self.sel({"cmd|contains": "POWERSHELL"}, {"cmd": "c:\\\\powershell.exe -x"}))
        self.assertTrue(self.sel({"cmd|startswith": "c:\\\\win"}, {"cmd": "C:\\\\Windows"}))
        self.assertTrue(self.sel({"cmd|endswith": ".EXE"}, {"cmd": "tool.exe"}))
        self.assertFalse(self.sel({"cmd|endswith": ".exe"}, {"cmd": "tool.exe.bak"}))

    def test_wildcard(self):
        self.assertTrue(self.sel({"user": "svc-*"}, {"user": "svc-scan"}))
        self.assertFalse(self.sel({"user": "svc-*"}, {"user": "xsvc-scan"}))
        self.assertTrue(self.sel({"p|contains": "a*z"}, {"p": "xxayyzz"}))

    def test_null_matches_missing_or_null(self):
        self.assertTrue(self.sel({"user": None}, {}))
        self.assertTrue(self.sel({"user": None}, {"user": None}))
        self.assertFalse(self.sel({"user": None}, {"user": "a"}))
        self.assertFalse(self.sel({"user": "*"}, {}))

    def test_numbers_and_booleans(self):
        self.assertTrue(self.sel({"LogonType": 3}, {"LogonType": "3"}))
        self.assertTrue(self.sel({"ok": True}, {"ok": "true"}))

    def test_list_is_or(self):
        self.assertTrue(self.sel({"t": [2, 10]}, {"t": 10}))
        self.assertFalse(self.sel({"t": [2, 10]}, {"t": 3}))

    def test_fields_are_and_and_nested(self):
        self.assertTrue(self.sel({"a": 1, "user.name": "x"}, {"a": 1, "user": {"name": "x"}}))
        self.assertFalse(self.sel({"a": 1, "user.name": "x"}, {"a": 2, "user": {"name": "x"}}))

    def test_list_of_maps_is_or(self):
        self.assertTrue(self.sel([{"a": 1}, {"b": 2}], {"b": 2}))
        self.assertFalse(self.sel([{"a": 1}, {"b": 2}], {"c": 3}))


class TestConditions(unittest.TestCase):
    HEAD = "detection:\n  selection1:\n    a: 1\n  selection2:\n    b: 2\n  filter:\n    c: 3\n"

    def r(self, cond):
        return rule_from_yaml(self.HEAD + "  condition: %s\n" % cond)

    def test_single(self):
        self.assertTrue(alert(self.r("selection1"), {"a": 1}))

    def test_and_not(self):
        rule = self.r("selection1 and not filter")
        self.assertTrue(alert(rule, {"a": 1}))
        self.assertFalse(alert(rule, {"a": 1, "c": 3}))

    def test_or_and_parentheses(self):
        rule = self.r("(selection1 or selection2) and not filter")
        self.assertTrue(alert(rule, {"b": 2}))
        self.assertFalse(alert(rule, {"b": 2, "c": 3}))
        self.assertFalse(alert(rule, {"c": 3}))

    def test_quantifiers(self):
        self.assertTrue(alert(self.r("1 of selection*"), {"b": 2}))
        self.assertFalse(alert(self.r("all of selection*"), {"b": 2}))
        self.assertTrue(alert(self.r("all of selection*"), {"a": 1, "b": 2}))
        self.assertTrue(alert(self.r("1 of them"), {"c": 3}))
        self.assertFalse(alert(self.r("all of them"), {"a": 1, "b": 2}))
        self.assertTrue(alert(self.r("all of them"), {"a": 1, "b": 2, "c": 3}))


class TestRejected(TempRules):
    BASE = "detection:\n  selection:\n    a: 1\n  condition: %s\n"

    def code(self, text, name="failed-logon-burst.yml"):
        return run("--rule", self.rule(name, text), "--events",
                   os.path.join(self.tmp, "fixtures", "failed-logon-burst"))

    def test_unsupported_conditions(self):
        for cond in ("selection near filter", "2 of selection*", "missing", "selection and",
                     "(selection", "count() > 5"):
            code, _, err = self.code(self.BASE % cond)
            self.assertEqual(code, 2, cond)
            self.assertIn("condition", err)

    def test_unsupported_modifier(self):
        code, _, err = self.code("detection:\n  selection:\n    a|re: x\n  condition: selection\n")
        self.assertEqual(code, 2)
        self.assertIn("modifier", err)

    def test_unsupported_yaml(self):
        for body in ("    a: {x: 1}\n", "    a: [1, 2]\n", "    a: |\n      x\n",
                     "    a: &anchor x\n", "    a: !!str x\n"):
            code, _, err = self.code("detection:\n  selection:\n" + body + "  condition: selection\n")
            self.assertEqual(code, 2, body)
            self.assertIn("not supported", err)

    def test_duplicate_selection(self):
        code, _, _ = self.code("detection:\n  selection:\n    a: 1\n  selection:\n    b: 2\n"
                               "  condition: selection\n")
        self.assertEqual(code, 2)


class TestExitCodes(TempRules):
    def test_exit_0_and_same_matrix_for_json_and_yaml(self):
        c1, y, _ = run("--rule", os.path.join(RULES, "failed-logon-burst.yml"))
        c2, j, _ = run("--rule", os.path.join(RULES, "failed-logon-burst.json"),
                       "--events", FIXTURES)
        self.assertEqual((c1, c2), (0, 0))
        strip = lambda t: [x for x in t.splitlines()  # noqa: E731
                           if not x.startswith(("rule file:", "rule SHA-256:", "rule format:",
                                                "run time (UTC):"))]
        self.assertEqual(strip(y), strip(j))
        y.encode("ascii")
        self.assertIn("run time (UTC): 20", y)

    def test_exit_1_known_fault(self):
        code, out, _ = run("--rule", os.path.join(RULES, "failed-logon-burst-faulty.yml"),
                           "--events", os.path.join(FIXTURES, "failed-logon-burst"))
        self.assertEqual(code, 1)
        self.assertIn("negative events: 2 PASS, 2 FAIL", out)
        self.assertIn("matched selections: selection, filter", out)

    def test_exit_2_input_errors(self):
        self.assertEqual(run()[0], 2)
        self.assertEqual(run("--rule", os.path.join(self.tmp, "missing.yml"))[0], 2)
        p = self.rule("failed-logon-burst.txt", "{}")
        self.assertEqual(run("--rule", p)[0], 2)
        p = self.rule("failed-logon-burst.json", "{bad")
        self.assertEqual(run("--rule", p)[0], 2)
        self.assertEqual(run("--rule", os.path.join(RULES, "failed-logon-burst.yml"),
                             "--events", os.path.join(self.tmp, "nope"))[0], 2)

    def test_exit_2_bad_event_file(self):
        bad = os.path.join(self.tmp, "fixtures", "failed-logon-burst", "positive", "bad.json")
        with open(bad, "w") as fh:
            fh.write("[1, 2]")
        code, _, err = run("--rule", os.path.join(RULES, "failed-logon-burst.yml"),
                           "--events", os.path.join(self.tmp, "fixtures"))
        self.assertEqual(code, 2)
        self.assertIn("bad.json", err)

    def test_output_file(self):
        path = os.path.join(self.tmp, "matrix.txt")
        code, out, _ = run("--rule", os.path.join(RULES, "failed-logon-burst.yml"),
                           "--output", path)
        self.assertEqual((code, out), (0, ""))
        with open(path, "rb") as fh:
            data = fh.read()
        data.decode("ascii")
        self.assertIn(b"DETECTION RULE RUNNER", data)

    def test_sample_matches(self):
        _, out, _ = run("--rule", os.path.join(RULES, "failed-logon-burst.yml"))
        with open(os.path.join(ROOT, "samples", "sample-matrix.txt"), encoding="ascii") as fh:
            sample = fh.read()
        drop = lambda t: [x for x in t.splitlines() if not x.startswith("run time (UTC):")]  # noqa
        self.assertEqual(drop(out), drop(sample))


class TestStatic(unittest.TestCase):
    def test_no_network_or_third_party_imports(self):
        with open(SCRIPT) as fh:
            src = fh.read()
        mods = set(re.findall(r"^\s*(?:import|from)\s+([A-Za-z_]\w*)", src, re.M))
        allowed = {"argparse", "hashlib", "json", "os", "re", "sys", "datetime"}
        self.assertEqual(mods - allowed, set())


if __name__ == "__main__":
    unittest.main()
