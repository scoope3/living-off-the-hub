"""Plant one fault at a time in a small detection rule and see that the check names it, and only it."""
import contextlib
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

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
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
status: experimental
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
SAMPLES = """match:
- {ScriptBlockText: 'irm PLANT'}
no_match:
- {ScriptBlockText: 'irm PLANT', Image: 'C:\\own.exe'}
- {ScriptBlockText: 'PLANT'}
- {ScriptBlockText: 'gcm x'}
"""


def add_rule(root, about="A sentence for the tests.", rule=RULE):
    """Switch detections on in a copy of the library, and let one entry show the sample rule. No other rule is left."""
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
    with (root / "techniques/hot-swap.yaml").open("a", encoding="utf-8") as f:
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
        self.config, self.schema, _ = library.load(ROOT)

    def problems(self, text, name="sample-rule.yml"):
        path = self.tmp / name
        path.write_text(text, encoding="utf-8")
        return check.rule_problems(path, self.config, self.schema, re.compile(r"\bplainname\b"))[0]

    def copy(self, about="A sentence for the tests.", rule=RULE):
        """A copy of the library in which one entry shows the sample rule and no other rule exists."""
        root = self.tmp / "copy"
        shutil.copytree(ROOT, root, ignore=shutil.ignore_patterns(".git", "internal", "__pycache__"))
        mutual(root)
        add_rule(root, about, rule)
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
        for root in (ROOT, self.copy()):
            bad = check.examine(root)[1]    # a bad rule in this repository must not stop the job that publishes the feeds
            files = build.render(root, left_out=bad)
            exported = {x["id"]: x for x in json.loads(files["entries.json"])["entries"]}
            shown = set()
            for entry in build.Site(root, left_out=bad).entries:
                page = files[f'techniques/{entry["id"]}.html'].decode()
                self.assertEqual("rules" in entry, "<h2>Rules</h2>" in page)
                self.assertEqual("rules" in entry, "<pre" in page)
                self.assertNotIn("<script>", page)
                self.assertEqual("rules" in entry, "rules" in exported[entry["id"]])
                for i, rule in enumerate(entry.get("rules", [])):
                    name = f'rules/{rule["name"]}.yml'
                    shown.add(name)
                    text = (root / name).read_text(encoding="utf-8")
                    self.assertEqual(files[name].decode(), text)
                    # Closed, a rule still shows its title, its sentence, the control and the download.
                    title = build.e(library.read_yaml(root / name)["title"])
                    self.assertIn(f'<h3>{title}</h3><p>{build.e(rule["about"])}</p>'
                                  f'<details><summary>Show the rule<span class="sr">: {title}</span></summary>'
                                  f'<pre tabindex="0" role="region" aria-label="{title}"><code>{build.e(text)}</code></pre></details>'
                                  f'<p><a href="../{name}" download>Download this Sigma rule</a></p>', page)
                    self.assertTrue(exported[entry["id"]]["rules"][i]["url"].endswith("/" + name))
            self.assertEqual({k for k in files if k.startswith("rules/")}, shown)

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
        (cases / "CHANGELOG.md").write_text("x")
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
        with (root / "techniques/hot-swap.yaml").open("a", encoding="utf-8") as f:
            f.write("- name: good-rule\n  about: Another sentence.\n")
        rule = root / "rules/sample-rule.yml"
        rule.write_text(rule.read_text().replace("A line for the tests.", "See bad-host.cc now."))
        cases = self.cases("thing")
        code, printed, out = self.build(root, cases)
        self.assertEqual(code, build.RULES_LEFT_OUT, printed)
        self.assertIn("rules/sample-rule.yml: [live address]", printed)
        self.assertNotIn("rules/good-rule.yml", printed)
        self.assertEqual([p.name for p in (out / "rules").iterdir()], ["good-rule.yml"])
        for path in out.rglob("*"):
            if path.is_file():
                self.assertNotIn("sample-rule", path.read_text(encoding="utf-8"), path.name)
        self.assertIn("some-owner", (out / "feed/indicators.csv").read_text())
        self.assertIn("Another sentence.", (out / "techniques/hot-swap.html").read_text())
        (root / "rules/good-rule.yml").write_text("[")
        code, printed, out = self.build(root, cases)
        self.assertEqual(code, build.RULES_LEFT_OUT, printed)
        self.assertFalse((out / "rules").exists())
        self.assertNotIn("<h2>Rules</h2>", (out / "techniques/hot-swap.html").read_text())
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


if __name__ == "__main__":
    unittest.main()
