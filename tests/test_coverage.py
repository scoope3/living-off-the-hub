"""The Detection page, the advice for organisations, and samples for every detection rule."""
import copy
import json
import pathlib
import re
import shutil
import sys
import tempfile
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
import build  # noqa: E402
import check  # noqa: E402
import library  # noqa: E402
import test_rules  # noqa: E402

try:
    import sigma
    from sigma.collection import SigmaCollection
    from sigma.conditions import ConditionAND, ConditionFieldEqualsValueExpression, ConditionNOT, ConditionOR
    from sigma.types import SigmaRegularExpression, SigmaRegularExpressionFlag, SigmaString, SpecialChars
except ImportError:
    sigma = None


def value_matches(value, text):
    if isinstance(value, SigmaRegularExpression):
        return re.search(str(value.regexp), text, re.I if SigmaRegularExpressionFlag.IGNORECASE in value.flags else 0) is not None
    assert isinstance(value, SigmaString), type(value)
    wild = {SpecialChars.WILDCARD_MULTI: ".*", SpecialChars.WILDCARD_SINGLE: "."}
    return re.fullmatch("".join(re.escape(p) if isinstance(p, str) else wild[p] for p in value.s), text, re.I | re.S) is not None


def matches(node, event):
    """Whether one event fits the condition that pySigma read from a rule."""
    if isinstance(node, ConditionAND):
        return all(matches(a, event) for a in node.args)
    if isinstance(node, ConditionOR):
        return any(matches(a, event) for a in node.args)
    if isinstance(node, ConditionNOT):
        return not matches(node.args[0], event)
    assert isinstance(node, ConditionFieldEqualsValueExpression), type(node)
    return node.field in event and value_matches(node.value, event[node.field])


def wrong(rule, samples):
    """The samples that a rule judges the wrong way."""
    loaded, = SigmaCollection.from_dicts([rule]).rules
    condition, = loaded.detection.parsed_condition
    tree = condition.parsed
    return [e for want in ("match", "no_match") for e in samples[want] if matches(tree, e) != (want == "match")]


class Samples(unittest.TestCase):
    def rules(self):
        yield "sample-rule", *(yaml.load(t, Loader=library.StrictLoader) for t in (test_rules.RULE, test_rules.SAMPLES))    # so that these tests can fail without any rule here
        for path in sorted((ROOT / "rules").glob("*.yml")):
            yield path.stem, library.read_yaml(path), library.read_yaml(ROOT / "tests/samples" / f"{path.stem}.yaml")

    @unittest.skipUnless(sigma, "left to the library tests, because a failure in the website job would stop the feeds")
    def test_every_rule_has_samples_and_every_sample_a_rule(self):
        self.assertEqual({p.stem for p in (ROOT / "rules").glob("*")}, {p.stem for p in (ROOT / "tests/samples").glob("*")})

    @unittest.skipUnless(sigma, "needs pysigma")
    def test_every_rule_matches_its_samples(self):
        for name, rule, samples in self.rules():
            with self.subTest(name):
                self.assertTrue(samples["match"] and samples["no_match"])
                self.assertEqual(wrong(rule, samples), [])

    @unittest.skipUnless(sigma, "needs pysigma")
    def test_no_part_of_a_rule_can_go_unnoticed(self):
        """Without one of its parts a rule judges at least one sample the wrong way."""
        for name, rule, samples in self.rules():
            for part in [p for p in rule["detection"] if p != "condition"]:
                with self.subTest(name, part=part):
                    changed = copy.deepcopy(rule)
                    # A selection then fits everything, and an exception nothing.
                    changed["detection"][part] = {"Any|re": ".*" if part.startswith("selection") else "(?!)"}
                    changed_samples = {k: [{**e, "Any": "x"} for e in v] for k, v in samples.items()}
                    self.assertTrue(wrong(changed, changed_samples))


class Off(unittest.TestCase):
    """With detections switched off, no page, file or export holds one."""
    def files(self, line):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "library"
            shutil.copytree(ROOT, root, ignore=shutil.ignore_patterns(".git", "internal", "__pycache__"))
            test_rules.add_rule(root)
            config = root / "config.yaml"
            text = config.read_text(encoding="utf-8")
            self.assertIn("show_detections: true\n", text)
            config.write_text(text.replace("show_detections: true\n", line), encoding="utf-8")
            return build.render(root), [x for _, x in library.load(root)[2]]

    def test_nothing_of_a_detection_is_published(self):
        for line in ("show_detections: false\n", "", "show_detections: 'yes'\n"):    # only a plain true switches them on
            files, entries = self.files(line)
            with self.subTest(line):
                self.assertFalse([k for k in files if k == "coverage.html" or k.startswith("rules/")])
                for x in json.loads(files["entries.json"])["entries"]:
                    self.assertFalse({"detection", "rules", "coverage"} & set(x))
                checks = [c["look_for"] for x in entries for slot in x["detection"].values() for c in slot]
                self.assertTrue(checks)
                checks += [t for x in entries for t in x["for_visitors"]["how_to_tell"] + x["honest_lookalikes"]]
                for name, data in files.items():
                    page = data.decode()
                    for text in [*checks, "A Sample Rule", "sample-rule"]:
                        self.assertNotIn(build.e(text), page, name)
                        self.assertNotIn(json.dumps(text, ensure_ascii=False), page, name)
                    for text in ("coverage.html", "<h2>Detection</h2>", "<h2>Rules</h2>", "Sigma rules", 'class="rule-facts"', "rules/index.json",
                                 *build.PLACES.values(), "Visible signs", "False positives"):
                        self.assertNotIn(text, page, name)

    def test_they_come_back_with_the_switch(self):
        files, _ = self.files("show_detections: true\n")
        self.assertIn("coverage.html", files)
        self.assertIn("rules/sample-rule.yml", files)
        self.assertIn("rules/index.json", files)

    def test_the_styles_of_the_rules_come_with_the_switch(self):
        style, rules = ((ROOT / "site" / name).read_text(encoding="utf-8") for name in ("style.css", "detection.css"))
        self.assertEqual(self.files("show_detections: false\n")[0]["assets/style.css"].decode(), style)
        self.assertEqual(self.files("show_detections: true\n")[0]["assets/style.css"].decode(), style + rules)
        self.assertNotIn("rule-facts", style)
        self.assertNotRegex(rules, r"(?i)url\(|@import|https?:|<script|href|\\|\bon[a-z]+=")    # like style.css, it loads nothing


class Coverage(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name) / "library"
        shutil.copytree(ROOT, self.root, ignore=shutil.ignore_patterns(".git", "internal", "__pycache__"))
        # Detections are on in this copy, whatever config.yaml says here. The rule says in its tags where it belongs, and no entry names it.
        test_rules.add_rule(self.root, rule=test_rules.PLACED, listed=False)
        self.site = build.Site(self.root)
        self.files = build.render(self.root)
        self.page = self.files["coverage.html"].decode()

    def test_every_check_is_on_the_page_under_its_place(self):
        exported = {x["id"]: x["coverage"] for x in json.loads(self.files["entries.json"])["entries"]}
        sections = dict(re.findall(r"<section><h2>([^<]*)</h2>(.*?)</section>", self.page, re.S))
        self.assertEqual(set(build.PLACES), set(build.SLOT_ORDER))
        shown = [t for slot, t in build.PLACES.items() if any(x["detection"][slot] for x in self.site.entries)]
        self.assertEqual(list(sections)[:len(shown)], shown)
        for slot, title in build.PLACES.items():
            groups = re.findall(r'<h3><a href="techniques/([a-z0-9-]+)\.html">.*?</h3>.*?<ul>(.*?)</ul>', sections.get(title, ""), re.S)
            entries = [x for x in self.site.entries if x["detection"][slot]]
            self.assertEqual([name for name, _ in groups], [x["id"] for x in entries])
            for (_, items), x in zip(groups, entries):
                items = re.findall(r"<li>(.*?)</li>", items, re.S)
                self.assertEqual(len(items), len(x["detection"][slot]))
                for item, c in zip(items, x["detection"][slot]):
                    self.assertTrue(item.startswith(build.e(c["look_for"])))
                    self.assertEqual("(not seen in a case yet)" in item, c["status"] == "suggested")
        for x in self.site.entries:
            for slot in build.SLOT_ORDER:
                seen = [c["status"] for c in x["detection"][slot]].count("seen in cases")
                self.assertEqual(exported[x["id"]][slot], {"seen_in_cases": seen, "suggested": len(x["detection"][slot]) - seen})
            self.assertEqual(exported[x["id"]]["rules"], len(x.get("rules", [])))

    def test_the_headings_are_the_ones_of_the_trade(self):
        self.assertEqual(list(build.PLACES.values()), ["Endpoint Artifacts", "Network Artifacts", "Repository Artifacts",
                                                       "Account and Audit Log Artifacts", "Package Registry Artifacts"])
        self.assertEqual(re.findall(r"<h2>([^<]*)</h2>", self.page), [t for slot, t in build.PLACES.items()
                                                                    if any(x["detection"][slot] for x in self.site.entries)])
        for name, data in self.files.items():
            for old in ("On the device", "In DNS, proxy and firewall logs", "On the repository", "On the GitHub account", "On the package page",
                        "Look-alikes", "What to look for"):
                self.assertNotIn(old, data.decode(), name)

    def test_a_rule_stands_first_under_its_place_with_its_facts(self):
        technique, case = test_rules.TECHNIQUE, test_rules.CASE
        name = build.e(next(x["name"] for x in self.site.entries if x["id"] == technique))
        address = build.e(f'{self.site.config["cases_url"]}/cases/{case}/index.md')
        facts = (f'<dl class="rule-facts"><div><dt>Technique</dt><dd><a href="techniques/{technique}.html">{name}</a></dd></div>'
                 f'<div><dt>Case</dt><dd><a href="{address}" rel="noopener noreferrer">{build.e(self.site.config["cases"][case])}</a></dd></div>'
                 '<div><dt>Log source</dt><dd>PowerShell script-block logs (event 4104)</dd></div><div><dt>Level</dt><dd>high</dd></div>'
                 '<div><dt>ATT&amp;CK</dt><dd><a href="https://attack.mitre.org/techniques/T1059/001/" rel="noopener noreferrer">T1059.001</a></dd></div>'
                 '<div><dt>Status</dt><dd>test</dd></div></dl>')
        rule = (f'<h3>Sigma rules</h3><ul class="rules"><li><h4>A Sample Rule</h4>{facts}'
                '<p><a href="rules/sample-rule.yml" download>Download<span class="sr"> the rule A Sample Rule</span></a></p></li></ul>')
        self.assertIn(f'<section><h2>Endpoint Artifacts</h2>{rule}<h3><a href="techniques/', self.page)
        self.assertEqual(self.page.count("<h4>"), 1)    # a rule is listed once, and its text is not on this page
        self.assertNotIn("A line for the tests.", self.page)
        self.assertNotIn("<pre", self.page)
        self.assertIn('<p>The rules are also listed <a href="rules/index.json">as JSON</a>.</p>', self.page)
        # On the page of its technique the same facts stand without the technique, and the links start one folder up.
        page = self.files[f"techniques/{technique}.html"].decode()
        own = facts.replace(f'<div><dt>Technique</dt><dd><a href="techniques/{technique}.html">{name}</a></dd></div>', "")
        self.assertIn(f"<h3>Sigma rules</h3><h4>A Sample Rule</h4><p>A line for the tests.</p>{own}<details>", page)

    def test_a_rule_for_network_logs_stands_under_the_network_heading(self):
        path = self.root / "rules/sample-rule.yml"
        for category, title in (("network_connection", "Network Artifacts"), ("dns_query", "Network Artifacts"), ("proxy", "Network Artifacts"),
                                ("process_creation", "Endpoint Artifacts"), ("registry_event", "Endpoint Artifacts")):
            with self.subTest(category):
                path.write_text(test_rules.PLACED.replace("category: ps_script", f"category: {category}"), encoding="utf-8")
                self.assertEqual(check.run(self.root)[0], [])
                sections = dict(re.findall(r"<section><h2>([^<]*)</h2>(.*?)</section>", build.Site(self.root).coverage_page(), re.S))
                self.assertEqual([t for t, text in sections.items() if "<h4>A Sample Rule</h4>" in text], [title])
                self.assertTrue(sections[title].startswith("<h3>Sigma rules</h3>"))
                listed = json.loads(build.render(self.root)["rules/index.json"])["rules"][0]
                self.assertEqual(listed["place"], "network" if title.startswith("Network") else "endpoint")
                self.assertEqual(listed["log"], build.LOGS.get(category, category))

    def test_the_detection_of_a_technique_starts_with_its_rules(self):
        for x in self.site.entries:
            page = self.files[f'techniques/{x["id"]}.html'].decode()
            section = page.partition("<h2>Detection</h2>")[2].partition("<h2>")[0]
            headings = re.findall(r"<h3>([^<]*)</h3>", section)
            places = [title for slot, title in build.PLACES.items() if x["detection"][slot]]
            self.assertEqual(headings, (["Sigma rules"] if x.get("rules") else []) + places + ["Visible signs", "False positives"])
            for text in x["for_visitors"]["how_to_tell"] + x["honest_lookalikes"]:
                self.assertIn(f"<li>{build.e(text)}</li>", section)
            self.assertNotIn("<h2>Rules</h2>", page)
        self.assertEqual([x["id"] for x in self.site.entries if x.get("rules")], [test_rules.TECHNIQUE])

    def test_names_and_checks_are_escaped(self):
        x = next(x for x in self.site.entries if x["detection"]["network"])
        x["name"] = x["detection"]["network"][0]["look_for"] = "<b>bold</b>"
        for page in (self.site.coverage_page(), self.site.entry(x)):
            self.assertNotIn("<b>", page)
            self.assertIn("&lt;b&gt;bold", page)

    def test_the_page_has_no_counts_or_gaps(self):
        for word in ("<table", " seen<", " suggested<", ">gap<", ">none<"):
            self.assertNotIn(word, self.page)

    def test_a_technique_page_shows_its_checks_by_place(self):
        for x in self.site.entries:
            page = self.files[f'techniques/{x["id"]}.html'].decode()
            self.assertNotIn("<h2>Coverage</h2>", page)
            for slot, title in build.PLACES.items():
                self.assertEqual(f"<h3>{title}</h3>" in page, bool(x["detection"][slot]))
                for c in x["detection"][slot]:
                    self.assertIn(f"<li>{build.e(c['look_for'])}", page)

    def test_techniques_without_a_rule_are_named(self):
        named = self.page.partition("Techniques without a Sigma rule: ")[2].partition("</p>")[0]
        self.assertEqual(set(re.findall(r'techniques/([a-z0-9-]+)\.html', named)),
                         {x["id"] for x in self.site.entries if not x.get("rules")})

    @unittest.skipUnless(sigma, "left to the library tests, because a failure in the website job would stop the feeds")
    def test_every_rule_is_listed_with_its_log(self):
        for name, path in self.site.rules.items():
            rule = library.read_yaml(path)
            self.assertIn(f"<h4>{build.e(rule['title'])}</h4>", self.page)
            self.assertIn(f'href="rules/{name}.yml" download', self.page)
            self.assertIn(rule["logsource"]["category"], build.LOGS)

    def test_the_link_to_the_feeds_needs_the_feeds(self):
        self.assertNotIn("indicators.html", self.page)

    def test_the_advice_is_on_the_page(self):
        for x in self.site.entries:
            page = self.files[f'techniques/{x["id"]}.html'].decode()
            self.assertEqual("<h3>For organisations</h3>" in page, "prevention" in x)
            for advice in x.get("prevention", []):
                self.assertIn(f'<li>{build.e(advice["advice"])}</li>', page)

    def test_faults_in_the_advice_are_named(self):
        good = "  advice: Block the hosts in the feeds that have no warning.\n  basis:\n  - encrypted-powershell-kit\n"
        faults = {
            "no basis": ("[schema]", good, "  advice: Block the hosts in the feeds that have no warning.\n"),
            "unknown basis": ("[schema]", good, good.replace("encrypted-powershell-kit", "no-such-case")),
            "unknown kind": ("[schema]", "- kind: block\n" + good, "- kind: hope\n" + good),
            "live host": ("[live address]", good, good.replace("the hosts", "bad-host.cc")),
            "command": ("[command]", good, good.replace("the hosts", "irm")),
        }
        for label, (tag, old, new) in faults.items():
            with self.subTest(label), tempfile.TemporaryDirectory() as tmp:
                root = pathlib.Path(tmp) / "copy"
                shutil.copytree(ROOT, root, ignore=shutil.ignore_patterns(".git", "internal", "__pycache__"))
                path = root / "techniques/readme-paste-trap.yaml"
                text = path.read_text(encoding="utf-8")
                self.assertIn(old, text)
                path.write_text(text.replace(old, new, 1), encoding="utf-8")
                found = [p for p in check.examine(root)[0] if p.startswith("readme-paste-trap.yaml: ")]
                self.assertEqual(len(found), 1, found)
                self.assertIn(f"{tag} prevention[1]", found[0])


if __name__ == "__main__":
    unittest.main()
