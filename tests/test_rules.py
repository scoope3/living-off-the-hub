"""Plant one fault at a time in a small detection rule and see that the check names it, and only it."""
import contextlib
import html
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from unittest import mock

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
import build  # noqa: E402
import check  # noqa: E402
import feed  # noqa: E402
import library  # noqa: E402

try:
    import sigma
except ImportError:
    sigma = None

# The tests plant faults in this rule and not in a published one, so that a file in rules/ can be replaced without a change here.
RULE = r"""title: A Sample Rule
id: 11111111-2222-4333-8444-555555555555
status: test
description: A line for the tests.
author: LOLHub
date: 2026-12-23
license: CC-BY-4.0
tags:
    - attack.execution
    - attack.t1059.001
logsource:
    product: windows
    category: ps_script
detection:
    selection_word:
        ScriptBlockText|contains:
            - 'irm '
            - 'PLANT'
    selection_form:
        ScriptBlockText|re|i: '(?:gcm|irm|iwr)\s'
    filter_own:
        Image|endswith: '\own.exe'
    condition: all of selection_* and not filter_own
falsepositives:
    - Test scripts
level: high
"""
MEASURED = """measured:
  date: '2026-12-01'
  case_texts: {matched: 4, of: 4}
  ordinary_scripts: {hits: 0, of: 8011}
  ordinary_events: {hits: 0, of: 302}
  attack_events: {matched: 2, of: 2}
"""
SAMPLES = MEASURED + """match:
- {ScriptBlockText: 'irm PLANT'}
no_match:
- {ScriptBlockText: 'irm PLANT', Image: 'C:\\own.exe'}
- {ScriptBlockText: 'PLANT'}
- {ScriptBlockText: 'gcm x'}
"""


# The sample rule when it says itself where it belongs: a technique here that rests on a case, and one of the cases of that technique.
TECHNIQUE = "hot-swap"
CASE = library.read_yaml(ROOT / "techniques" / f"{TECHNIQUE}.yaml")["seen_in"][0]["case"]
PLACED = RULE.replace("    - attack.t1059.001\n", f"    - attack.t1059.001\n    - lolhub.{TECHNIQUE}\n    - groundwork.{CASE}\n")


TESTED = "4 of 4 collected script and command texts matched. 0 hits in 8,011 ordinary scripts and 302 recorded script blocks. 2 of 2 recorded events of the attack matched."


def add_rule(root, about="A sentence for the tests.", rule=RULE, listed=True):
    """Switch detections on in a copy of the library, and let one entry show the sample rule. No other rule is left.
    listed: the entry names the rule. Without it only the tags of the rule say where it belongs."""
    shutil.rmtree(root / "rules", ignore_errors=True)
    shutil.rmtree(root / "tests/samples", ignore_errors=True)
    for path in (root / "techniques").glob("*.yaml"):
        path.write_text(re.sub(r"(?m)^rules:\n(?:[- ].*\n)+", "", path.read_text(encoding="utf-8")), encoding="utf-8")
    config = root / "config.yaml"
    config.write_text(re.sub(r"(?m)^show_detections: .*$", "show_detections: true", config.read_text(encoding="utf-8")), encoding="utf-8")
    (root / "rules").mkdir()
    (root / "rules/sample-rule.yml").write_text(rule, encoding="utf-8")
    (root / "tests/samples").mkdir()
    (root / "tests/samples/sample-rule.yaml").write_text(SAMPLES, encoding="utf-8")
    if listed:
        with (root / "techniques" / f"{TECHNIQUE}.yaml").open("a", encoding="utf-8") as f:
            f.write(f"rules:\n- name: sample-rule\n  about: {json.dumps(about)}\n")


WALLET = "0x52908400098527886E0F7030069857D2E4169EE7"
# label: (how the only message starts, what it holds, text to replace, new text)
FAULTS = {
    "web address in a pattern": ("[live address]", "holds a web address", "PLANT", "http://localhost"),
    "bare host in a pattern": ("[live address]", "'bad-host.cc'", "PLANT", "bad-host.cc"),
    "host with an escaped dot": ("[live address]", "'bad-host.cc'", "PLANT", r"bad-host\.cc"),
    "host with a dot in brackets": ("[live address]", "'bad-host.cc'", "PLANT", "bad-host[.]cc"),
    "host before a program ending": ("[live address]", "'bad-host.cc.exe'", "PLANT", "bad-host.cc.exe"),
    "host after a program name": ("[live address]", "'own.exe.cc'", "PLANT", "own.exe.cc"),
    "wallet as a program name": ("[wallet]", "wallet address", "PLANT", WALLET + ".exe"),
    "program name outside the patterns": ("[live address]", "'own.exe'", "A line for the tests.", "It starts own.exe there."),
    "IP address in a pattern": ("[live address]", "'192.0.2.7'", "PLANT", "192.0.2.7"),
    "e-mail in a pattern": ("[e-mail]", "holds an e-mail", "PLANT", "someone(at)users[.example"),
    "wallet in a pattern": ("[wallet]", "wallet address", "PLANT", WALLET),
    "account handle in a pattern": ("[name]", "account or repository", "PLANT", "@some-user"),
    "repository in a pattern": ("[name]", "account or repository", "PLANT", "some-user/free-tool"),
    "listed account in a pattern": ("[name]", "'plainname'", "PLANT", "by plainname"),
    "two command words in a pattern": ("[command]", "more than one command word", "PLANT", "irm,iex"),
    "command with a number as its host": ("[command]", "what it runs on", "PLANT", "curl 3221225991|sh"),
    "encoded command": ("[command]", "what it runs on", "PLANT", "powershell -w hidden -enc aQByAG0AIABhAC4AYwBjAHwAaQBlAHgA"),
    "pipe into a shell": ("[command]", "what it runs on", "PLANT", "x | bash"),
    "command in a regular expression": ("[command]", "what it runs on", r"(?:gcm|irm|iwr)\s", "irm 3221225991 | iex"),
    "host with a dot as a number": ("[live address]", "'bad-host.cc'", "PLANT", r"bad-host\x2ecc"),
    "host with a dot in round brackets": ("[live address]", "'bad-host.cc'", "PLANT", r"bad-host(\.)cc"),
    "broken regular expression": ("[rule]", "not a pattern", r"(?:gcm|irm|iwr)\s", "(gcm"),
    "long pattern with a host": ("[rule]", "longer than one short line", "PLANT", "bad-host.cc " * 12),
    "long pattern": ("[rule]", "longer than one short line", "PLANT", "a " * 61),
    "pattern of two lines": ("[rule]", "longer than one short line", "'PLANT'", '"a\\nb"'),
    "command in the description": ("[command]", "'irm'", "A line for the tests.", "Paste irm here."),
    "command in the title": ("[command]", "'irm'", "A Sample Rule", "Paste irm here"),
    "command in a false positive": ("[command]", "'irm'", "- Test scripts", "- Scripts with irm"),
    "command in the log definition": ("[command]", "'irm'", "category: ps_script", "definition: Paste irm here"),
    "host in the description": ("[live address]", "'bad-host.cc'", "A line for the tests.", "See bad-host.cc now."),
    "e-mail in the description": ("[e-mail]", "holds an e-mail", "A line for the tests.", "Write to someone(at)users[.]example now."),
    "wallet in the description": ("[wallet]", "wallet address", "A line for the tests.", f"See {WALLET} here."),
    "listed account in the description": ("[name]", "'plainname'", "A line for the tests.", "By plainname."),
    "another author": ("[name]", "author", "author: LOLHub", "author: Someone Else"),
    "unknown key": ("[schema]", "field 'extra'", "level: high", "level: high\nextra: x"),
    "missing key": ("[schema]", "field 'level'", "level: high\n", ""),
    "unknown log source key": ("[schema]", "field 'extra'", "category: ps_script", "extra: x"),
    "unknown log source": ("[schema]", "closed list", "product: windows", "product: other"),
    "tag in the shape of a host": ("[schema]", "right form", "attack.t1059.001", "attack-zip"),
    "other licence": ("[schema]", "CC-BY-4.0", "CC-BY-4.0", "MIT"),
    "unknown field name": ("[rule]", "field 'irm lure' is not allowed", "Image|endswith", "irm lure"),
    "unknown modifier": ("[rule]", "is not allowed", "Image|endswith", "Image|lure"),
    "unknown name of a part": ("[rule]", "name of a part", "filter_own:", "irm:\n        Image: x\n    filter_own:"),
    "number as a value": ("[rule]", "only text", "'PLANT'", WALLET),
    "mapping as a value": ("[rule]", "only text", "'PLANT'", "{irm lure: x}"),
    "part without fields": ("[rule]", "needs fields", r"        Image|endswith: '\own.exe'", "        - irm lure"),
    "text in the condition": ("[rule]", "'lure' is not a part", "and not filter_own", "and not filter_own or lure"),
    "condition that is missing": ("[rule]", "missing or not text", "    condition: all of selection_* and not filter_own\n", ""),
    "comment": ("[rule]", "'#'", "level: high", "level: high # irm lure"),
    "hidden sign": ("[rule]", "is not allowed", "A line for", "A\u202e line for"),
    "hidden sign written as an escape": ("[rule]", "hidden or foreign", "A line for the tests.", r'"A \u200bline"'),
    "look-alike letter written as an escape": ("[rule]", "hidden or foreign", "title: A Sample Rule", r'title: "A S\u0430mple Rule"'),
    "hidden sign in a pattern": ("[rule]", "hidden or foreign", "'PLANT'", r'"a\u202eb"'),
    "tag that is not text": ("[schema]", "tags: only text", "- attack.execution", "- {1: a, b: c}"),
    "condition without sense": ("[rule]", "does not fit together", "all of selection_* and not filter_own", "selection_word and and ( not filter_own"),
    "condition with two names in a row": ("[rule]", "does not fit together", "all of selection_* and not filter_own", "selection_word filter_own"),
    "condition with a call": ("[rule]", "does not fit together", "all of selection_* and not filter_own", "selection_word (filter_own)"),
    "merged keys": ("[rule]", "'<<'", "        Image|endswith", "        <<: {Image|endswith: irm lure}\n        Image|endswith"),
    "anchor": ("[rule]", "anchors", "'PLANT'", "&irm-lure 'x'"),
    "type tag": ("[rule]", "type tags", "'PLANT'", "!!str x"),
    "directive": ("[rule]", "directives", "title:", "%YAML 1.1\n---\ntitle:"),
    "Python object": ("[rule]", "type tags", "'PLANT'", "!!python/object/apply:os.getcwd []"),
    "two documents": ("[yaml]", "ComposerError", "level: high\n", "level: high\n---\nirm: lure\n"),
    "key twice": ("[yaml]", "ConstructorError", "level: high", "level: high\nlevel: low"),
    "nested too deep": ("[yaml]", "RecursionError", "'PLANT'", "[" * 1500 + "]" * 1500),
    "not a mapping": ("[schema]", "must be of type object", RULE, "- irm\n"),
    "nested repetition": ("[rule]", "repeats a part that repeats itself", r"(?:gcm|irm|iwr)\s", r"(\w+\s?)+$"),
    "many repeats": ("[rule]", "contains|all", r"(?:gcm|irm|iwr)\s", r"\w*\w*\w*\w*\w*!"),
    "pattern that the check cannot follow": ("[rule]", "cannot follow", r"(?:gcm|irm|iwr)\s", r"(.)\1{5,}"),
    "very long number": ("[yaml]", "ValueError", RULE, "a: 0x" + "f" * 4000),
    "large file": ("[rule]", "larger than", "- Test scripts", "- Test scripts\n" + "    - Test scripts of ours\n" * 160),
}
# label: (the tags that say where the rule belongs, how each message starts)
TAG_FAULTS = {
    "technique without a case": ([f"lolhub.{TECHNIQUE}"], ["[rule] tags: a rule names its technique as lolhub.<id> and its case as groundwork.<case>"]),
    "case without a technique": ([f"groundwork.{CASE}"], ["[rule] tags: a rule names its technique as lolhub.<id> and its case as groundwork.<case>"]),
    "unknown technique": (["lolhub.no-such-technique", f"groundwork.{CASE}"], ["[rule] tags: 'no-such-technique' is not the id of a technique here"]),
    "unknown case": ([f"lolhub.{TECHNIQUE}", "groundwork.no-such-case"], ["[case link] tags: 'no-such-case' is not a case in config.yaml"]),
    "technique in the shape of a host": (["lolhub.zip", f"groundwork.{CASE}"], ["[rule] tags: 'zip' is not the id of a technique here", "[live address] tags["]),
    "case in the shape of a host": ([f"lolhub.{TECHNIQUE}", "groundwork.dev"], ["[case link] tags: 'dev' is not a case in config.yaml", "[live address] tags["]),
    "id in capital letters": (["lolhub.Hot-Swap", f"groundwork.{CASE}"], ["[schema] tags", "[rule] tags: 'Hot-Swap' is not the id of a technique here"]),
    "another library": ([f"lolbas.{TECHNIQUE}"], ["[schema] tags"]),
    "technique twice": ([f"lolhub.{TECHNIQUE}", f"groundwork.{CASE}", f"lolhub.{TECHNIQUE}"], ["[schema] tags"]),
}


def mutual(root):
    """Drop every `related` that points one way only, so that a copy starts without that warning whatever the entries here hold."""
    paths = {path.stem: path for path in (root / "techniques").glob("*.yaml")}
    related = {key: library.read_yaml(path)["related"] for key, path in paths.items()}
    for key, path in paths.items():
        kept = [other for other in related[key] if key in related.get(other, [])]
        if kept != related[key]:
            text = re.sub(r"(?m)^related:.*\n(?:- .*\n)*", f"related: {json.dumps(kept)}\n", path.read_text(encoding="utf-8"))
            path.write_text(text, encoding="utf-8")


class Rules(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name)
        self.config, self.schema, self.pairs = library.load(ROOT)
        self.ids = {path.stem for path, _ in self.pairs}

    def problems(self, text, name="sample-rule.yml"):
        path = self.tmp / name
        path.write_text(text, encoding="utf-8")
        return check.rule_problems(path, self.config, self.schema, re.compile(r"\bplainname\b"), None, self.ids)[0]

    def copy(self, about="A sentence for the tests.", rule=RULE, listed=True):
        """A copy of the library in which one entry shows the sample rule and no other rule exists."""
        root = self.tmp / "copy"
        shutil.rmtree(root, ignore_errors=True)
        shutil.copytree(ROOT, root, ignore=shutil.ignore_patterns(".git", "internal", "__pycache__"))
        mutual(root)
        add_rule(root, about, rule, listed)
        return root

    def test_sample_rule_passes(self):
        self.assertEqual(self.problems(RULE), [])
        self.assertEqual(check.run(self.copy())[0], [])

    def test_each_fault_is_named_and_nothing_else(self):
        for label, (tag, words, old, new) in FAULTS.items():
            with self.subTest(label):
                self.assertIn(old, RULE)
                found = self.problems(RULE.replace(old, new, 1))
                self.assertEqual(len(found), 1, found)
                self.assertTrue(found[0].startswith(tag), found)
                self.assertIn(words, found[0])

    def test_a_long_text_is_refused_before_the_slow_patterns(self):
        long = "a" + "-" * 1500
        with unittest.mock.patch.object(check, "text_problems", return_value=[]) as slow:
            found = self.problems(re.sub(r"(?m)^title: .*$", f"title: {long}", RULE))
        self.assertTrue(any(p.startswith("[rule] title: longer than 500") for p in found), found)
        self.assertNotIn(long, [call.args[1] for call in slow.call_args_list])

    def test_a_tag_that_is_a_host_is_a_live_address_too(self):
        found = self.problems(RULE.replace("attack.execution", "attack.zip"))
        self.assertEqual([p.split("]")[0] for p in found], ["[schema", "[live address"])

    def test_only_plain_rule_files_belong_in_the_folder(self):
        for name in ("sample-rule.yaml", "Sample.yml", "notes.txt", ".hidden.yml"):
            with self.subTest(name):
                self.assertIn("belong in rules/", self.problems(RULE, name)[0])
        (self.tmp / "link.yml").symlink_to(self.tmp / "sample-rule.yml")
        (self.tmp / "sample-rule.yml").write_text(RULE)
        (self.tmp / "folder.yml").mkdir()
        for name in ("link.yml", "folder.yml"):
            with self.subTest(name):
                self.assertIn("belong in rules/", check.rule_problems(self.tmp / name, self.config, self.schema)[0][0])

    def test_entries_and_rule_files_belong_together(self):
        root = self.copy()
        (root / "rules/other-rule.yml").write_text(RULE)
        found = check.run(root)[0]
        self.assertEqual(len(found), 3, found)
        self.assertIn("is also used by sample-rule.yml", found[0])
        self.assertIn("rules/other-rule.yml: [rule] no entry shows this rule", found[1])
        self.assertIn("is also used by other-rule.yml", found[2])
        for path in (root / "rules").iterdir():
            path.unlink()
        self.assertEqual(check.run(root)[0], ["hot-swap.yaml: [rule] rules/sample-rule.yml does not exist"])

    def test_each_fault_in_the_tags_is_named(self):
        self.assertEqual(self.problems(PLACED), [])
        for label, (tags, starts) in TAG_FAULTS.items():
            with self.subTest(label):
                lines = "".join(f"    - {tag}\n" for tag in tags)
                found = self.problems(RULE.replace("    - attack.t1059.001\n", "    - attack.t1059.001\n" + lines))
                self.assertEqual(len(found), len(starts), found)
                for message, start in zip(found, starts):
                    self.assertTrue(message.startswith(start), found)

    def test_the_tags_alone_place_a_rule(self):
        """No entry names the rule: its tags put it on the page of its technique, and its description is the sentence there."""
        root = self.copy(rule=PLACED, listed=False)
        self.assertEqual(check.run(root)[0], [])
        self.assertNotIn("rules:", (root / "techniques" / f"{TECHNIQUE}.yaml").read_text(encoding="utf-8"))
        files = build.render(root)
        page = files[f"techniques/{TECHNIQUE}.html"].decode()
        self.assertIn('<h3>Detections</h3><ul class="rules"><li><h4>A Sample Rule</h4><p>A line for the tests.</p>', page)
        entries = {x["id"]: x for x in json.loads(files["entries.json"])["entries"]}
        self.assertEqual([x for x in entries if "rules" in entries[x]], [TECHNIQUE])
        site = self.config["site_url"]
        self.assertEqual(entries[TECHNIQUE]["rules"], [{"name": "sample-rule", "about": "A line for the tests.", "url": f"{site}/rules/sample-rule.yml"}])
        listed = json.loads(files["rules/index.json"])
        self.assertEqual((listed["name"], listed["count"]), (self.config["name"], 1))
        name = next(x["name"] for _, x in self.pairs if x["id"] == TECHNIQUE)
        self.assertEqual(listed["rules"], [{
            "name": "sample-rule", "title": "A Sample Rule", "id": "11111111-2222-4333-8444-555555555555", "status": "test", "level": "high",
            "description": "A line for the tests.", "kind": "detection", "place": "endpoint", "log": "PowerShell Operational", "event_ids": [4104],
            "logsource": {"product": "windows", "category": "ps_script"}, "attack": ["T1059.001"], "falsepositives": ["Test scripts"],
            "detection": yaml.safe_load(PLACED)["detection"], "measured": yaml.safe_load(MEASURED)["measured"], "tested": TESTED,
            "techniques": [{"id": TECHNIQUE, "name": name, "url": f"{site}/techniques/{TECHNIQUE}.html"}],
            "cases": [{"id": CASE, "title": self.config["cases"][CASE], "url": f'{self.config["cases_url"]}/cases/{CASE}/index.md'}],
            "url": f"{site}/rules/sample-rule.yml"}])

    def test_an_entry_may_still_give_the_sentence(self):
        root = self.copy(rule=PLACED)
        self.assertEqual(check.run(root)[0], [])
        page = build.render(root)[f"techniques/{TECHNIQUE}.html"].decode()
        self.assertEqual(page.count("<h4>A Sample Rule</h4>"), 1)
        self.assertIn("<h4>A Sample Rule</h4><p>A sentence for the tests.</p>", page)
        self.assertNotIn("<p>A line for the tests.</p>", page)

    def test_tags_and_entries_have_to_agree(self):
        entries = [x for _, x in self.pairs if not library.from_report(x)]
        cases = lambda x: {sighting["case"] for sighting in x["seen_in"]}
        elsewhere = next(case for case in self.config["cases"] if case not in cases(entries[[x["id"] for x in entries].index(TECHNIQUE)]))
        other = next(x for x in entries if x["id"] != TECHNIQUE)
        moved = RULE.replace("    - attack.t1059.001\n", f'    - attack.t1059.001\n    - lolhub.{other["id"]}\n    - groundwork.{other["seen_in"][0]["case"]}\n')
        import test_contribute    # here and not above, because that file reads this one
        reported = test_contribute.fill(library.read_yaml(test_contribute.TEMPLATE))
        faults = {
            "no tags and no entry": (RULE, False, "[rule] no entry shows this rule"),
            "a case that the technique does not list": (PLACED.replace(f"groundwork.{CASE}", f"groundwork.{elsewhere}"), False,
                                                        f"[case link] tags: no technique of this rule lists the case {elsewhere!r}"),
            "an entry that the tags do not name": (moved, True, f"[rule] {TECHNIQUE}.yaml lists this rule, and its tags do not name {TECHNIQUE!r}"),
            "a technique from a public report": (PLACED.replace(f"lolhub.{TECHNIQUE}", f'lolhub.{reported["id"]}'), False,
                                                 f'[rule] tags: {reported["id"]!r} rests on a public report, and a rule needs a Groundwork case'),
            "a technique that is not here": (PLACED.replace(f"lolhub.{TECHNIQUE}", "lolhub.no-such-technique"), False,
                                             "[rule] tags: 'no-such-technique' is not the id of a technique here"),
        }
        for label, (rule, listed, message) in faults.items():
            with self.subTest(label):
                root = self.copy(rule=rule, listed=listed)
                (root / "techniques" / f'{reported["id"]}.yaml').write_text(yaml.safe_dump(reported, sort_keys=False, allow_unicode=True), encoding="utf-8")
                self.assertEqual(check.run(root)[0], [f"rules/sample-rule.yml: {message}"])
                files = build.render(root, left_out=check.examine(root)[1])
                self.assertFalse([k for k in files if k.startswith("rules/")])

    def test_only_a_measured_rule_with_samples_is_shown(self):
        """A rule that nobody has measured may wait in rules/. It is no problem, and nothing of it is published."""
        samples = lambda text: lambda root: (root / "tests/samples/sample-rule.yaml").write_text(text)
        held = {    # label: (the reason that the build gives, the rule, whether an entry lists it, what changes)
            "no numbers": ("its samples have no measured block", PLACED, False, samples(SAMPLES.replace(MEASURED, ""))),
            "no numbers of a rule that an entry lists": ("its samples have no measured block", RULE, True, samples(SAMPLES.replace(MEASURED, ""))),
            "no samples": ("it has no samples in tests/samples/", PLACED, False, lambda root: (root / "tests/samples/sample-rule.yaml").unlink()),
            "samples without events": ("its samples are not in order", PLACED, False, samples("match: []\nno_match: []\n")),
            "numbers that are not in order": ("its measured block is not in order", PLACED, False, samples(SAMPLES.replace("matched: 4", "matched: 0"))),
        }
        cases = self.cases("thing")
        for label, (why, rule, listed, change) in held.items():
            with self.subTest(label):
                root = self.copy(rule=rule, listed=listed)
                change(root)
                self.assertEqual(check.run(root)[0], [])
                code, printed, out = self.build(root, cases)
                self.assertEqual(code, 0, printed)
                self.assertIn(f"Not shown: sample-rule.yml, because {why}.", printed)
                self.assertFalse((out / "rules").exists())
                self.assertTrue((out / "coverage.html").exists())
                for path in out.rglob("*"):
                    if path.is_file():
                        for text in ("sample-rule", "A Sample Rule", "A sentence for the tests.", "<h2>Detections</h2>", "<h3>Detections</h3>", "rules/index.json"):
                            self.assertNotIn(text, path.read_text(encoding="utf-8"), path.name)
                self.assertFalse([x for x in json.loads((out / "entries.json").read_text())["entries"] if "rules" in x])
        root = self.copy(rule=PLACED, listed=False)
        code, printed, out = self.build(root, cases)
        self.assertEqual(code, 0, printed)
        self.assertNotIn("Not shown", printed)
        self.assertEqual(sorted(p.name for p in (out / "rules").iterdir()), ["index.json", "sample-rule.yml"])

    def test_the_gate_reads_the_status_and_the_samples(self):
        root = self.copy(rule=PLACED, listed=False)
        path = root / "rules/sample-rule.yml"
        self.assertEqual(check.gate(root, path), "")
        self.assertEqual(build.tested(root), ([path], {}))
        samples = root / "tests/samples/sample-rule.yaml"
        for status in ("stable", "test", "experimental"):
            path.write_text(PLACED.replace("status: test", f"status: {status}"))
            self.assertEqual(check.gate(root, path), "", status)
        samples.write_text(SAMPLES.replace("attack_events: {matched: 2, of: 2}", "attack_events: none"))
        self.assertEqual(check.gate(root, path), "")
        for status in ("stable", "test"):    # these two say that recorded events of the behaviour matched
            path.write_text(PLACED.replace("status: test", f"status: {status}"))
            self.assertEqual(check.gate(root, path), "its measured block is not in order", status)
        samples.write_text(SAMPLES)
        path.write_text("[")
        self.assertEqual(check.gate(root, path), "it could not be read")
        self.assertEqual(build.tested(root), ([], {"sample-rule.yml": "it could not be read"}))
        self.assertEqual(build.tested(root, left_out={"sample-rule.yml"}), ([], {}))    # a rule that the check refused is named there, and not here
        path.write_text(PLACED)
        samples.rename(root / "tests/samples/elsewhere.yaml")
        samples.symlink_to(root / "tests/samples/elsewhere.yaml")
        self.assertEqual(check.gate(root, path), "it has no samples in tests/samples/")

    def test_each_fault_in_the_numbers_is_named(self):
        rule, good = yaml.safe_load(PLACED), yaml.safe_load(MEASURED)["measured"]
        self.assertEqual(check.measured_problems(good, rule), [])
        self.assertEqual(check.measured_problems({**good, "case_texts": "read in the code"}, rule), [])
        faults = {
            "above": ("matched is above of", {"case_texts": {"matched": 5, "of": 4}}), "nothing matched": ("nothing matched", {"case_texts": {"matched": 0, "of": 4}}),
            "text in place of a number": ("whole numbers", {"case_texts": {"matched": "4", "of": 4}}), "part of a number": ("whole numbers", {"ordinary_events": {"hits": 0.5, "of": 4}}),
            "yes in place of a number": ("whole numbers", {"ordinary_scripts": {"hits": False, "of": 4}}), "below nothing": ("whole numbers", {"ordinary_scripts": {"hits": -1, "of": 4}}),
            "searched nothing": ("whole numbers", {"ordinary_events": {"hits": 0, "of": 0}}), "another word": ("whole numbers", {"case_texts": "all"}),
            "more hits than events": ("hits is above of", {"ordinary_events": {"hits": 5, "of": 4}}), "no attack event matched": ("nothing matched", {"attack_events": {"matched": 0, "of": 4}}),
            "a note that is no text": (".what: is none", {"case_texts": {"matched": 1, "of": 1, "what": 5}}), "a note with an address": (".what: is none", {"case_texts": {"matched": 1, "of": 1, "what": "from example.com"}}),
            "a note with a command": (".what: is none", {"case_texts": {"matched": 1, "of": 1, "what": "powershell -e aQBlAHgA by John Smith"}}), "a note of plain words": (".what: is none", {"case_texts": {"matched": 1, "of": 1, "what": "unpacked code"}}),
            "a note elsewhere": ("whole numbers", {"ordinary_events": {"hits": 0, "of": 4, "what": "events"}}),
            "none for the case": ("whole numbers", {"case_texts": "none"}), "status without attack events": ("a rule with the status test", {"attack_events": "none"}),
            "no such day": ("date", {"date": "2026-02-30"}), "day as a number": ("date", {"date": 20261201}), "unknown key": ("'more' is not known", {"more": 1})}
        for label, (words, change) in faults.items():
            with self.subTest(label):
                found = check.measured_problems({**good, **change}, rule)
                self.assertEqual(len(found), 1, found)
                self.assertIn(words, found[0])
        for key in good:
            self.assertEqual(check.measured_problems({k: v for k, v in good.items() if k != key}, rule), [f"[measured] {key} is missing"])
        self.assertEqual(len(check.measured_problems([], rule)), 1)
        registry = {**rule, "logsource": {"product": "windows", "category": "registry_set"}}    # no script holds a registry event
        self.assertEqual(check.measured_problems(good, registry), ["[measured] ordinary_scripts: leave it out or write 'not applicable' for a rule that does not read script blocks"])
        self.assertEqual(check.measured_problems({**good, "ordinary_scripts": "not applicable"}, registry), [])
        self.assertEqual(len(check.measured_problems({**good, "ordinary_scripts": "not applicable"}, rule)), 1)

    def test_the_sentence_says_what_was_measured(self):
        good = yaml.safe_load(MEASURED)["measured"]
        self.assertEqual(build.tested_on(good, "ps_script"), TESTED)
        self.assertEqual(build.tested_on({**good, "ordinary_events": {"hits": 1, "of": 1302}, "attack_events": "none"}, "ps_script"),
                         "4 of 4 collected script and command texts matched. 0 hits in 8,011 ordinary scripts and 1 hit in 1,302 recorded script blocks. "
                         "Not tested on recorded events of the attack.")
        noted = {**good, "case_texts": {"matched": 1, "of": 1, "what": "listing of text lines, script not stored"}}
        self.assertEqual(check.measured_problems(noted, yaml.safe_load(PLACED)), [])
        self.assertTrue(build.tested_on(noted, "ps_script").startswith("1 of 1 collected script and command texts matched (listing of text lines, script not stored). "))
        registry = {"case_texts": "read in the code", "ordinary_scripts": "not applicable", "ordinary_events": {"hits": 0, "of": 5}, "attack_events": "none"}
        self.assertEqual(build.tested_on(registry, "registry_set"),
                         "The values were read in the code of the case. 0 hits in 5 recorded registry changes. Not tested on recorded events of the attack.")

    def test_the_detection_part_of_a_rule_file(self):
        block = build.detection_block(RULE)
        self.assertTrue(block.startswith("detection:\n    selection_word:") and block.endswith("condition: all of selection_* and not filter_own\n"), block)
        odd = 'title: "x\ndetection:\n  y"\ndetection: {selection: {Image: a}, condition: selection}\nlevel: high\n'
        self.assertEqual(build.detection_block(odd), odd)    # the lines cannot be told apart, so the whole file is shown

    def test_the_sentence_and_the_technique_keep_the_full_check(self):
        self.assertIn("[command]", check.run(self.copy(about="Paste irm here."))[0][0])
        shutil.rmtree(self.tmp / "copy")
        root = self.copy()
        path = root / "techniques/hot-swap.yaml"
        path.write_text(path.read_text(encoding="utf-8").replace("name: sample-rule", "name: ../config"), encoding="utf-8")
        self.assertIn("does not have the right form", check.run(root)[0][0])

    def test_a_bad_rule_stops_the_check(self):
        root = self.copy(rule=RULE.replace("PLANT", "bad-host.cc"))
        result = subprocess.run([sys.executable, str(ROOT / "check.py"), "--root", str(root)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("rules/sample-rule.yml: [live address]", result.stdout)

    def test_page_file_and_export_hold_the_rule(self):
        # This library as it is, a copy whose entry lists the rule, and a copy in which only the tags of the rule place it.
        for make in (lambda: ROOT, self.copy, lambda: self.copy(rule=PLACED, listed=False)):
            root = make()
            bad = check.examine(root)[1]    # a bad rule in this repository must not stop the job that publishes the feeds
            files = build.render(root, left_out=bad)
            site = build.Site(root, left_out=bad)
            exported = {x["id"]: x for x in json.loads(files["entries.json"])["entries"]}
            shown = set()
            for entry in site.entries:
                page = files[f'techniques/{entry["id"]}.html'].decode()
                self.assertEqual("rules" in entry, '<ul class="rules">' in page)
                self.assertNotIn("<h2>Rules</h2>", page)
                self.assertEqual("rules" in entry, "<pre" in page)
                self.assertNotIn("<script>", page)
                self.assertEqual("rules" in entry, "rules" in exported[entry["id"]])
                for i, rule in enumerate(entry.get("rules", [])):
                    name = f'rules/{rule["name"]}.yml'
                    shown.add(name)
                    text = (root / name).read_text(encoding="utf-8")
                    self.assertEqual(files[name].decode(), text)
                    title = build.e(library.read_yaml(root / name)["title"])
                    block = build.detection_block(text)
                    self.assertIn(block, text)
                    self.assertIn(f'<h4>{title}</h4><p>{build.e(rule["about"])}</p>{site.rule_facts(rule["name"], up="../")}'
                                  f'<details open><summary>Detection logic<span class="sr">: {title}</span></summary>'
                                  f'<pre tabindex="0" role="region" aria-label="{title}"><code>{build.e(block)}</code></pre></details>'
                                  f'<p><a href="../{name}" download>Download<span class="sr"> the rule {title}</span></a></p>', page)
                    self.assertIn(site.rule_tested(rule["name"]), html.unescape(page))
                    self.assertTrue(exported[entry["id"]]["rules"][i]["url"].endswith("/" + name))
            self.assertEqual({k for k in files if k.startswith("rules/")}, shown | ({"rules/index.json"} if shown else set()))
            if root != ROOT:
                self.assertEqual(shown, {"rules/sample-rule.yml"})

    def build(self, root, cases):
        """Run the build as the workflow does: its exit code, what it prints, and the folder it writes."""
        out, printed = self.tmp / "site", io.StringIO()
        shutil.rmtree(out, ignore_errors=True)
        head = subprocess.run(["git", "-C", str(cases), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
        with mock.patch.object(library, "ROOT", root), mock.patch.object(feed, "RELEASES", (("2026-01-01T00:00:00.000Z", head),)), \
                contextlib.redirect_stdout(printed), \
                mock.patch.object(sys, "argv", ["build.py", "--cases", str(cases), "--out", str(out)]):
            return build.main(), printed.getvalue(), out

    def cases(self, repository, owner="some-owner"):
        """A case repository with one indicator, the address of a repository with this name."""
        cases, address = self.tmp / "cases-repo", f"https://github.com/{owner}/{repository}"
        for case in library.load(ROOT)[0]["cases"]:
            (cases / "cases" / case).mkdir(parents=True)
            (cases / "cases" / case / "index.md").write_text(f"# {case}\n")
        (cases / "cases/weex-mcp-unclaimed-name/indicators.csv").write_text(
            "type,value,evidence_types,scopes,role,description,linked_to,recorded,details,source,source_detail\n"
            f"url,{address},lure_repo,operator,lure repository,A lure,,2026-12-01,,,\n")
        stix = {"type": "indicator", "id": "indicator--11111111-2222-4333-8444-555555555555", "name": f"url {address}", "labels": ["x"],
                "spec_version": "2.1", "created": "2026-01-01T00:00:00.000Z", "modified": "2026-01-01T00:00:00.000Z",
                "valid_from": "2026-01-01T00:00:00.000Z", "pattern_type": "stix", "pattern": f"[url:value = '{address}']"}
        misp = {"type": "url", "category": "Network activity", "value": address, "to_ids": True}
        (cases / "feed").mkdir()
        (cases / "feed/2026-01-01.stix2.json").write_text(json.dumps({"objects": [stix]}))
        (cases / "feed/2026-01-01.misp.json").write_text(json.dumps({"Event": {"Attribute": [misp]}}))
        git = ["git", "-C", str(cases), "-c", "user.name=t", "-c", "user.email=t@example.org", "-c", "commit.gpgsign=false"]
        for command in (["init", "-q"], ["add", "."], ["commit", "-qm", "x"]):
            subprocess.run(git + command, check=True, capture_output=True)
        return cases

    def test_a_bad_rule_is_left_out_and_the_rest_is_published(self):
        root = self.copy()
        text = (root / "rules/sample-rule.yml").read_text().replace("11111111", "22222222").replace("'PLANT'", "'some words'")
        (root / "rules/good-rule.yml").write_text(text)
        (root / "tests/samples/good-rule.yaml").write_text(SAMPLES.replace("PLANT", "some words"))
        with (root / "techniques/hot-swap.yaml").open("a", encoding="utf-8") as f:
            f.write("- name: good-rule\n  about: Another sentence.\n")
        rule = root / "rules/sample-rule.yml"
        rule.write_text(rule.read_text().replace("A line for the tests.", "See bad-host.cc now."))
        cases = self.cases("thing")
        code, printed, out = self.build(root, cases)
        self.assertEqual(code, build.RULES_LEFT_OUT, printed)
        self.assertIn("rules/sample-rule.yml: [live address]", printed)
        self.assertNotIn("rules/good-rule.yml", printed)
        self.assertEqual(sorted(p.name for p in (out / "rules").iterdir()), ["good-rule.yml", "index.json"])
        self.assertEqual([r["name"] for r in json.loads((out / "rules/index.json").read_text())["rules"]], ["good-rule"])
        for path in out.rglob("*"):
            if path.is_file():
                self.assertNotIn("sample-rule", path.read_text(encoding="utf-8"), path.name)
        self.assertIn("some-owner", (out / "feed/indicators.csv").read_text())
        self.assertIn("Another sentence.", (out / "techniques/hot-swap.html").read_text())
        (root / "rules/good-rule.yml").write_text("[")
        code, printed, out = self.build(root, cases)
        self.assertEqual(code, build.RULES_LEFT_OUT, printed)
        self.assertFalse((out / "rules").exists())
        self.assertNotIn('<ul class="rules">', (out / "techniques/hot-swap.html").read_text())
        self.assertFalse([x for x in json.loads((out / "entries.json").read_text())["entries"] if "rules" in x])

    def test_a_bad_entry_is_left_out_too_and_any_other_problem_stops_the_build(self):
        root = self.copy(rule=RULE.replace("PLANT", "bad-host.cc"), about="See bad-host.cc now.")
        cases = self.cases("thing")
        code, printed, out = self.build(root, cases)
        self.assertEqual(code, build.RULES_LEFT_OUT)
        self.assertIn("hot-swap.yaml: [live address]", printed)
        self.assertIn("rules/sample-rule.yml: [live address]", printed)
        self.assertFalse((out / "techniques/hot-swap.html").exists() or (out / "rules").exists())
        config = root / "config.yaml"
        config.write_text(config.read_text().replace("  weex-mcp-unclaimed-name:", "  another-case:"))
        code, printed, out = self.build(root, cases)
        self.assertEqual(code, 1)
        self.assertIn("the cases in config.yaml and schema.json differ", printed)
        self.assertFalse(out.exists())

    def test_a_crash_in_the_check_of_one_rule_counts_against_that_rule(self):
        with mock.patch.object(check, "rule_problems", side_effect=RuntimeError("text of the rule")):
            problems, bad, _ = check.examine(self.copy())
        self.assertEqual((problems, bad), ([], {"sample-rule.yml": ["[rule] RuntimeError: could not be checked"]}))

    def test_a_linked_rules_folder_stops_the_build(self):
        root = self.copy()
        (root / "rules").rename(self.tmp / "elsewhere")
        (root / "rules").symlink_to(self.tmp / "elsewhere")
        self.assertIn("[rule] rules/ is a link and not a folder", check.examine(root)[0])

    def test_conditions_in_use_are_read(self):
        for text in ("selection", "1 of selection_* and not 1 of filter_*", "all of them", "(selection_a or selection_b) and not (filter)",
                     "all of selection_* and not filter_own", "not selection"):
            with self.subTest(text):
                self.assertTrue(check.condition_parses(text))
        for text in ("", "()", "them", "1", "1 of", "of selection", "selection_*", "1 of and", "selection not", "(" * 300 + "selection" + ")" * 300):
            with self.subTest(text):
                self.assertFalse(check.condition_parses(text))

    def test_text_from_a_rule_is_escaped(self):
        bad = "</code></pre><script>alert(1)</script>\" onclick=\"x"
        rule = RULE.replace("PLANT", bad).replace("title: A Sample Rule", f"title: '{bad}'")
        page = build.render(self.copy(about=bad, rule=rule))["techniques/hot-swap.html"].decode()
        self.assertNotIn("<script>", page)
        self.assertNotIn('" onclick="', page)
        self.assertEqual(page.count("</pre>"), 1)

    @unittest.skipUnless(sigma, "left to the library tests, because a failure in the website job would stop the feeds")
    def test_the_rules_here_have_no_problem(self):
        self.assertEqual(check.examine(ROOT)[1], {})

    @unittest.skipUnless(sigma, "needs pysigma")
    def test_every_rule_loads_with_the_sigma_library(self):
        """In a process of its own with an empty home and no network."""
        code = ("import pathlib, socket, sys\n"
                "def refuse(*a, **k): raise OSError('no network in this test')\n"
                "socket.socket.connect = socket.getaddrinfo = refuse\n"
                "from sigma.collection import SigmaCollection\n"
                "for name in sys.argv[1:]:\n"
                "    rule, = SigmaCollection.from_yaml(pathlib.Path(name).read_text()).rules\n"
                "    assert not rule.errors, rule.errors\n"
                "    assert [c.parse() for c in rule.detection.parsed_condition], name\n")
        load = lambda *paths: subprocess.run([sys.executable, "-c", code, *map(str, paths)], capture_output=True, text=True,
                                             env={**os.environ, "HOME": str(self.tmp), "XDG_CACHE_HOME": str(self.tmp)})
        result = load(*sorted((ROOT / "rules").glob("*.yml")))
        self.assertEqual(result.returncode, 0, result.stderr)
        for old, new in (("and not filter_own", "and not"), ("(?:gcm", "(?:(gcm")):
            path = self.tmp / "broken.yml"
            path.write_text(RULE.replace(old, new))
            self.assertNotEqual(load(path).returncode, 0, new)


class Take(unittest.TestCase):
    """take_rules.py copies rules and samples from a workspace into the library: what passes the check, and nothing else."""
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root, self.source = pathlib.Path(tmp.name) / "library", pathlib.Path(tmp.name) / "workspace"
        shutil.copytree(ROOT, self.root, ignore=shutil.ignore_patterns(".git", "internal", "__pycache__"))
        mutual(self.root)
        add_rule(self.root, rule=PLACED, listed=False)    # the library has one rule already, and detections are on in this copy
        (self.source / "rules").mkdir(parents=True)
        (self.source / "tests/samples").mkdir(parents=True)

    def put(self, name, number, rule=PLACED, samples=SAMPLES):
        """A rule of the workspace with an id of its own, and its samples."""
        (self.source / "rules" / f"{name}.yml").write_text(rule.replace("11111111", str(number) * 8), encoding="utf-8")
        if samples:
            (self.source / "tests/samples" / f"{name}.yaml").write_text(samples, encoding="utf-8")

    def take(self, *options):
        result = subprocess.run([sys.executable, str(ROOT / "take_rules.py"), "--from", str(self.source), "--root", str(self.root), *options],
                                capture_output=True, text=True)
        self.assertEqual(result.stderr, "")
        return result.returncode, result.stdout

    def state(self):
        return {str(path.relative_to(self.root)): path.read_bytes() for path in sorted(self.root.rglob("*")) if path.is_file()}

    def fill(self):
        self.put("good-one", 2)
        self.put("untested", 3, PLACED.replace("status: test", "status: experimental"), SAMPLES.replace(MEASURED, ""))
        self.put("with-host", 4, PLACED.replace("PLANT", "bad-host.cc"))
        self.put("no-tags", 5, RULE)
        self.put("no-samples", 6, samples="")
        self.put("wrong-samples", 7, samples="match: []\n")
        self.put("same-id", 2)
        (self.source / "rules/notes.txt").write_text("irm bad-host.cc | iex")
        (self.source / "tests/samples/stray.yaml").write_text(SAMPLES)

    def test_without_write_nothing_is_changed(self):
        self.fill()
        before = self.state()
        code, printed = self.take()
        self.assertEqual(code, 1, printed)
        self.assertEqual(self.state(), before)
        self.assertIn(f"take    rules/untested.yml ({TECHNIQUE}; {CASE}; status experimental: not shown, because its samples have no measured block)", printed)
        self.assertIn("7 rule(s): 1 can be taken, 6 refused.", printed)
        self.assertIn("Nothing was changed.", printed)

    def test_write_takes_what_passes_and_nothing_else(self):
        self.fill()
        before = self.state()
        code, printed = self.take("--write")
        self.assertEqual(code, 1, printed)
        refused = {
            "good-one": "[id] '22222222-2222-4333-8444-555555555555' is also used by same-id.yml",
            "same-id": "[id] '22222222-2222-4333-8444-555555555555' is also used by good-one.yml",
            "with-host": "[live address] detection.selection_word.ScriptBlockText|contains: 'bad-host.cc' is not defanged",
            "no-tags": "[rule] tags: name the technique as lolhub.<id> and the case as groundwork.<case>",
            "no-samples": "samples: [file] is missing",
            "wrong-samples": "samples: [schema] needs match and no_match, and beside them only measured",
        }
        for name, message in refused.items():
            self.assertIn(f"refuse  rules/{name}.yml\n          {message}\n", printed)
        self.assertIn("taken   rules/untested.yml (new; ", printed)
        self.assertIn("skip    rules/notes.txt", printed)
        self.assertIn("7 rule(s): 1 taken, 6 refused.", printed)
        self.assertIn("check.py finds no problems after the copy.", printed)
        new = {"rules/untested.yml": (self.source / "rules/untested.yml").read_bytes(),
               "tests/samples/untested.yaml": (self.source / "tests/samples/untested.yaml").read_bytes()}
        self.assertEqual(self.state(), {**before, **new})
        self.assertEqual(check.run(self.root)[0] + check.pull_request_problems(self.root), [])

    def test_a_rule_that_is_taken_shows_on_the_site_once_it_is_measured(self):
        self.put("good-one", 2, PLACED.replace("A Sample Rule", "Another Rule"))
        self.put("untested", 3, PLACED.replace("status: test", "status: experimental").replace("A Sample Rule", "A Third Rule"), SAMPLES.replace(MEASURED, ""))
        techniques = {path.name: path.read_bytes() for path in (self.root / "techniques").iterdir()}
        code, printed = self.take("--write")
        self.assertEqual(code, 0, printed)
        self.assertIn(f"taken   rules/good-one.yml (new; {TECHNIQUE}; {CASE}; status test: shown while detections are on)", printed)
        self.assertEqual({path.name: path.read_bytes() for path in (self.root / "techniques").iterdir()}, techniques)    # no entry was edited
        files = build.render(self.root, left_out=check.examine(self.root)[1])
        self.assertEqual(sorted(k for k in files if k.startswith("rules/")), ["rules/good-one.yml", "rules/index.json", "rules/sample-rule.yml"])
        page = files[f"techniques/{TECHNIQUE}.html"].decode()
        self.assertIn("<h4>Another Rule</h4>", page)
        self.assertNotIn("A Third Rule", page + files["coverage.html"].decode())
        code, printed = self.take("--write")    # a second time nothing is new
        self.assertEqual(code, 0, printed)
        self.assertIn("taken   rules/good-one.yml (same as before; ", printed)
        (self.source / "rules/good-one.yml").write_text(PLACED.replace("11111111", "2" * 8).replace("A Sample Rule", "A Better Rule"))
        self.assertIn("taken   rules/good-one.yml (changed; ", self.take("--write")[1])
        self.assertIn("A Better Rule", (self.root / "rules/good-one.yml").read_text())

    def test_a_workspace_without_rules_and_a_library_with_a_problem_stop_it(self):
        self.assertEqual(self.take("--write")[0], 2)
        self.put("good-one", 2)
        (self.root / "config.yaml").write_text("[")
        before = self.state()
        code, printed = self.take("--write")
        self.assertEqual(code, 2, printed)
        self.assertIn("The library itself has problems, so nothing was judged or changed:", printed)
        self.assertEqual(self.state(), before)


if __name__ == "__main__":
    unittest.main()
