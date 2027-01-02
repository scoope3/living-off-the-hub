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
                    changed_samples = {k: [{**e, "Any": "x"} for e in samples[k]] for k in ("match", "no_match")}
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
                self.assertFalse([k for k in files if k in ("coverage.html", "logs.html") or k.startswith("rules/")])
                for x in json.loads(files["entries.json"])["entries"]:
                    self.assertFalse({"detection", "rules", "coverage"} & set(x))
                checks = [text for x in entries for slot in x["detection"].values() for a in slot for text in (build.code(a["field"]), build.conditions(a["value"]))]
                self.assertTrue(checks)
                pages = "".join(data.decode() for name, data in files.items() if name.endswith(".html"))
                for x in entries:    # an advice line may name the same field
                    for line in x["for_visitors"]["what_to_do"] + x["for_visitors"].get("response", []) + [p["advice"] for p in x.get("prevention", [])]:
                        pages = pages.replace(f"<li>{build.advice(line)}</li>", "")
                self.assertFalse([text for text in checks if text in pages])
                checks = []
                checks += [t for x in entries for t in x["for_visitors"]["how_to_tell"] + x["honest_lookalikes"]]
                for name, data in files.items():
                    page = data.decode()
                    for text in [*checks, "A Sample Rule", "sample-rule"]:
                        self.assertNotIn(build.e(text), page, name)
                        self.assertNotIn(json.dumps(text, ensure_ascii=False), page, name)
                    for text in ("coverage.html", "logs.html", "<h2>Detection</h2>", "<h2>Rules</h2>", 'class="artifacts"', 'class="rule-facts"', build.HUNTS, "rules/index.json",
                                 *build.PLACES.values(), "Visible signs", "False positives"):
                        self.assertNotIn(text, page, name)

    def test_they_come_back_with_the_switch(self):
        files, _ = self.files("show_detections: true\n")
        self.assertIn("coverage.html", files)
        self.assertIn("logs.html", files)
        self.assertIn("rules/sample-rule.yml", files)
        self.assertIn("rules/index.json", files)

    def test_the_styles_of_the_rules_come_with_the_switch(self):
        style, worlds, rules = ((ROOT / "site" / name).read_text(encoding="utf-8") for name in ("style.css", "worlds.css", "detection.css"))
        style += worlds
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
        self.logs = self.files["logs.html"].decode()

    def blocks(self, page=None):
        """The part of the Detection page for each technique."""
        return dict(re.findall(r'<article id="([^"]*)">(.*?)</article>', page or self.page, re.S))

    def groups(self, page=None):
        """The part of the page by log for each log."""
        return dict(re.findall(r'<section class="log-group" id="[^"]*"><h2>([^<]*)</h2>(.*?)</section>', page or self.logs, re.S))

    def rows(self, table):
        return [dict(re.findall(r'<td data-label="([^"]*)"><div>(.*?)</div></td>', row, re.S)) for row in re.findall(r"<tr>(<td.*?)</tr>", table, re.S)]

    def same(self, row, a):
        ids = a.get("event_id", [])
        return ((row["Log"], row["Field"], row["Value"]) == (build.e(a["log"]), build.code(a["field"]), build.conditions(a["value"]))
                and row.get("Event ID", "") == ", ".join(map(str, ids if isinstance(ids, list) else [ids])))

    def test_every_artifact_is_on_the_page_under_its_technique_and_place(self):
        exported = {x["id"]: x["coverage"] for x in json.loads(self.files["entries.json"])["entries"]}
        blocks = self.blocks()
        self.assertEqual(set(build.PLACES), set(build.SLOT_ORDER))
        for x in self.site.entries:
            several = sum(bool(x["detection"][slot]) for slot in build.PLACES) > 1
            parts = re.split(r'<tr class="place"><th scope="rowgroup" colspan="[0-9]">([^<]*)</th></tr>', blocks[x["id"]])
            parts = dict(zip(parts[1::2], parts[2::2]))
            for slot, title in build.PLACES.items():
                wanted = x["detection"][slot]
                self.assertEqual(title in parts, several and bool(wanted))
                found = self.rows(parts.get(title, "") if several else blocks[x["id"]].partition("<table")[2]) if wanted else []
                for a in wanted:
                    row, = [r for r in found if self.same(r, a)]
                    for source in self.site.artifact_source(x, a):
                        self.assertIn(source, row["Source"])
                self.assertLessEqual(len(found), len(wanted))
            for slot in build.SLOT_ORDER:
                seen = [a["status"] for a in x["detection"][slot]].count("seen in cases")
                self.assertEqual(exported[x["id"]][slot], {"seen_in_cases": seen, "reported": len(x["detection"][slot]) - seen})
            self.assertEqual(exported[x["id"]]["rules"], len(x.get("rules", [])))

    def test_every_artifact_and_rule_is_on_the_page_by_log(self):
        groups = self.groups()
        self.assertEqual(list(groups), [g for g in build.LOG_GROUPS if g in groups])
        found = {group: [r for r in self.rows(text) if "Field" in r] for group, text in groups.items()}
        wanted = {}
        for x in self.site.entries:
            for slot in build.PLACES:
                for a in x["detection"][slot]:
                    group = build.log_group(slot, a["log"])
                    wanted.setdefault(group, []).append(a)
                    row, = [r for r in found[group] if self.same(r, a)]
                    self.assertIn(f'<a href="techniques/{x["id"]}.html">{build.e(x["name"])}</a>', row["Technique"])
        for group, rows in found.items():
            self.assertLessEqual(len(rows), len(wanted.get(group, [])))
            self.assertEqual(re.search(rf'<a href="#{build.anchor(group)}">[^<]*</a> <span class="quiet">([^<]*)</span>', self.logs)[1].endswith(build.many(len(rows), "artifact")), bool(rows))
        self.assertIn('<a href="coverage.html#sample-rule">A Sample Rule</a>', groups["PowerShell"])

    def test_the_group_of_a_log(self):
        for slot, log, group in (("endpoint", "Sysmon", "Sysmon"), ("network", "Sysmon", "Sysmon"), ("endpoint", "PowerShell Operational", "PowerShell"),
                                 ("endpoint", "Defender Operational", "Windows event logs"), ("endpoint", "Security", "Windows event logs"),
                                 ("endpoint", "process_access", "Files and settings"), ("network", "Web proxy with request headers", "Web proxy"),
                                 ("account", "User record (GitHub API)", "GitHub API"), ("account", "GitHub audit log", "GitHub audit and security logs"),
                                 ("repository", "README", "Files in the repository"), ("package_registry", "npm registry metadata", "Package registries")):
            self.assertEqual(build.log_group(slot, log), group)

    def test_every_link_inside_the_two_pages_has_a_target(self):
        ids = {name: re.findall(r' id="([^"]*)"', self.files[name].decode()) for name in ("coverage.html", "logs.html")}
        for name, found in ids.items():
            self.assertEqual(len(found), len(set(found)), name)
            for page, target in re.findall(r'href="((?:coverage|logs)\.html)?#([^"]*)"', self.files[name].decode()):
                self.assertIn(target, ids[page or name])

    def test_a_rule_of_two_techniques_stands_once_in_full(self):
        one, two = [x for x in self.site.entries if not library.from_report(x)][:2]
        for x in (one, two):
            x["rules"] = [{"name": "sample-rule", "about": "A line for the tests."}]
        page = self.site.coverage_page()
        self.assertEqual(page.count('id="sample-rule"'), 1)
        self.assertEqual(sum('<p>See also <a href="#sample-rule">A Sample Rule</a></p>' in text for text in self.blocks(page).values()), 1 + (test_rules.TECHNIQUE not in (one["id"], two["id"])))

    def test_the_same_artifact_of_two_techniques_is_one_row(self):
        one, two = [x for x in self.site.entries if not library.from_report(x)][:2]
        rows = lambda x: [{"log": "Sysmon", "event_id": [12, 13], "field": "TargetObject", "value": "*\\sample; Image: *\\sample.exe", "status": "seen in cases",
                           "basis": [x["seen_in"][0]["case"]]}, {"log": "Another log", "field": "a", "value": "b", "status": "seen in cases", "basis": [x["seen_in"][0]["case"]]}]
        for x in (one, two):
            x["detection"] = {**x["detection"], "endpoint": rows(x)}
        table = self.site.artifacts([one, two], ["endpoint"], technique=True)
        other, row = self.rows(table)
        self.assertNotIn("Event ID", other)
        self.assertIn("<td></td>", table)
        self.assertEqual(row["Event ID"], "12, 13")
        self.assertEqual(row["Value"], "<code>*\\<wbr>sample</code><br><code>Image: *\\<wbr>sample.exe</code>")
        self.assertEqual(build.code("commit.author.name"), "<code>commit.<wbr>author.<wbr>name</code>")
        self.assertEqual(build.code("/a/b or /c.txt"), "<code>/a/<wbr>b or /c.txt</code>")
        self.assertTrue(all(f'techniques/{x["id"]}.html' in row["Technique"] for x in (one, two)))
        self.assertNotIn(">Technique<", self.site.artifacts([one], ["endpoint"]))
        for x in (one, two):
            x["detection"]["endpoint"].pop(0)
        self.assertNotIn("Event ID", self.site.artifacts([one, two], ["endpoint"], technique=True))    # no row has one

    def test_the_headings_are_the_ones_of_the_trade(self):
        self.assertEqual(list(build.PLACES.values()), ["Endpoint Artifacts", "Network Artifacts", "Repository Artifacts",
                                                       "Account Artifacts", "Package Registry Artifacts"])
        self.assertEqual((build.RULES, build.HUNTS), ("Detections", "Threat Hunting"))
        self.assertIn('<div class="intro"><h1>Detection</h1><p>', self.page)
        features = [build.e(title) for _, title, *_ in self.site.features()]
        self.assertEqual(re.findall(r"<h2>([^<]*)</h2>", self.page), ["Rules"] + features)
        self.assertEqual(re.findall(r'<a class="w w-[a-z-]+" href="#[a-z-]+">([^<]*)<span>', self.page), features)
        for name, data in self.files.items():
            for old in ("On the device", "In DNS, proxy and firewall logs", "On the repository", "On the GitHub account", "On the package page",
                        "Look-alikes", "What to look for", "Visible signs", "Account and Audit Log Artifacts"):
                self.assertNotIn(old, data.decode(), name)

    def test_what_was_not_tested_stands_once_on_the_about_page(self):
        for words in ("were not run against logs", "until it has matched recorded events of the attack"):
            self.assertEqual({n: d.decode().count(words) for n, d in self.files.items() if words in d.decode()}, {"about.html": 1})

    def test_a_rule_has_its_facts_and_its_logic(self):
        technique, case = test_rules.TECHNIQUE, test_rules.CASE
        name = build.e(next(x["name"] for x in self.site.entries if x["id"] == technique))
        address = build.e(f'{self.site.config["cases_url"]}/cases/{case}/index.md')
        facts = (f'<dl class="rule-facts">'
                 f'<div><dt>Case</dt><dd><a href="{address}" rel="noopener noreferrer">{build.e(self.site.config["cases"][case])}</a></dd></div>'
                 '<div><dt>Log</dt><dd>PowerShell Operational</dd></div><div><dt>Event ID</dt><dd>4104</dd></div><div><dt>Level</dt><dd>high</dd></div>'
                 '<div><dt>ATT&amp;CK</dt><dd><a href="https://attack.mitre.org/techniques/T1059/001/" rel="noopener noreferrer">T1059.001</a></dd></div>'
                 f'<div><dt>False positives</dt><dd>Test scripts</dd></div><div><dt>Status</dt><dd>test</dd></div><div><dt>Tested</dt><dd>{test_rules.TESTED}</dd></div></dl>')
        logic = build.e(build.detection_block(test_rules.PLACED))
        rest = ('<details><summary>Sigma<span class="sr">: A Sample Rule</span></summary>'
                f'<pre tabindex="0" role="region" aria-label="A Sample Rule"><code>{logic}</code></pre></details>'
                '<p><a href="%srules/sample-rule.yml" download>Download<span class="sr"> the rule A Sample Rule</span></a></p></li></ul>')
        self.assertIn(f'<ul class="rules"><li id="sample-rule"><p class="kind">Detection</p><h4>A Sample Rule</h4><p>A line for the tests.</p>{facts}{rest % ""}',
                      self.blocks()[technique])
        short = {"Rule": '<a href="#sample-rule">A Sample Rule</a>', "Technique": f'<a href="techniques/{technique}.html">{name}</a>',
                 "Log": "PowerShell Operational 4104", "Level": "high", "Type": "Detection"}
        self.assertEqual(self.rows(self.page.partition("<h2>Rules</h2>")[2].partition("</table>")[0]), [short])
        self.assertIn('<p><a href="rules/index.json">Rules as JSON</a></p>', self.page)
        # On the page of its technique the links start one folder up.
        page = self.files[f"techniques/{technique}.html"].decode()
        self.assertIn(f'<h3>Detections</h3><ul class="rules"><li><h4>A Sample Rule</h4><p>A line for the tests.</p>{facts}{rest % "../"}', page)

    def test_the_level_and_the_log_decide_where_a_rule_stands(self):
        path = self.root / "rules/sample-rule.yml"
        samples = self.root / "tests/samples/sample-rule.yaml"
        for level, kind in (("critical", "Detection"), ("medium", "Detection"), ("low", "Threat hunting"), ("informational", "Threat hunting")):
            with self.subTest(level):
                path.write_text(test_rules.PLACED.replace("level: high", f"level: {level}"), encoding="utf-8")
                files = build.render(self.root)
                self.assertIn(f'<p class="kind">{kind}</p><h4>A Sample Rule</h4>', files["coverage.html"].decode())
                heading = {"Detection": "Detections", "Threat hunting": "Threat Hunting"}[kind]
                self.assertIn(f'<h3>{heading}</h3><ul class="rules"><li><h4>A Sample Rule</h4>', files[f"techniques/{test_rules.TECHNIQUE}.html"].decode())
                self.assertEqual(json.loads(files["rules/index.json"])["rules"][0]["kind"], kind.lower())
        samples.write_text(test_rules.SAMPLES.replace("  ordinary_scripts: {hits: 0, of: 8011}\n", ""), encoding="utf-8")
        for category, place in (("network_connection", "network"), ("dns_query", "network"), ("proxy", "network"),
                                ("process_creation", "endpoint"), ("registry_event", "endpoint")):
            with self.subTest(category):
                path.write_text(test_rules.PLACED.replace("category: ps_script", f"category: {category}"), encoding="utf-8")
                self.assertEqual(check.run(self.root)[0], [])
                listed = json.loads(build.render(self.root)["rules/index.json"])["rules"][0]
                self.assertEqual((listed["place"], listed["log"]), (place, build.LOGS.get(category, [category])[0]))

    def test_the_detection_of_a_technique_starts_with_its_rules(self):
        for x in self.site.entries:
            page = self.files[f'techniques/{x["id"]}.html'].decode()
            section = page.partition("<h2>Detection</h2>")[2].partition("<h2>")[0]
            places = [title for slot, title in build.PLACES.items() if x["detection"][slot]]
            rules = bool(x.get("rules"))
            self.assertEqual(re.findall(r"<h3>([^<]*)</h3>", section), ["Detections"] * rules + ["Artifacts"] * bool(places))
            self.assertEqual(re.findall(r'<tr class="place"><th [^>]*>([^<]*)</th>', section), places if len(places) > 1 else [])
            if rules:
                self.assertIn("<dt>False positives</dt><dd>Test scripts</dd>", section)
            for text in x["for_visitors"]["how_to_tell"] + x["honest_lookalikes"]:    # they stay in the file of the entry
                self.assertFalse([name for name, data in self.files.items() if build.e(text) in data.decode()])
        self.assertEqual([x["id"] for x in self.site.entries if x.get("rules")], [test_rules.TECHNIQUE])
        x["detection"] = {slot: [] for slot in build.SLOT_ORDER}    # an entry without a rule and an artifact has no such section
        self.assertNotIn("<h2>Detection</h2>", self.site.entry({**x, "rules": []}))

    def test_names_and_values_are_escaped(self):
        x = next(x for x in self.site.entries if x["detection"]["network"])
        x["name"] = "<b>bold</b>"
        x["detection"]["network"][0].update(log="<b>bold</b>", field="<b>bold</b>", value="<b>bold</b>; Image: <b>bold</b>")
        for page in (self.site.coverage_page(), self.site.logs_page(), self.site.entry(x)):
            self.assertNotIn("<b>", page)
            self.assertGreaterEqual(page.count("&lt;b&gt;bold"), 5)

    def test_what_a_field_and_a_value_may_hold(self):
        config = self.site.config
        found = lambda text: [p.split("]")[0][1:] for p in check.artifact_text_problems("x", text, config)]
        for text in (r"*\Temp\sample.exe; ParentImage: *\python.exe", "commit.author.name", "repo.create", "github.event.pull_request.title", "README.md",
                     r"*\fix.zip", "*/workflows/*", "/tmp/a_b/c.txt.bak", "api[.]github[.]com", "actions/checkout", "*/encrypted/1.zip",
                     r"*\pl.py", "repo.access and repo.rename, soon after a git.push", "steps.with.ref: main"):
            with self.subTest(text):
                self.assertEqual(found(text), [])
        for text, tag in (("evil.com", "live address"), (r"*\evil.com", "live address"), ("evil.zip", "live address"), ("evil.cc.exe", "live address"),
                          ("evil.com/fix.zip", "live address"), ("repo.evil.com", "live address"), ("git.io", "live address"), ("192.0.2.7", "live address"),
                          ("https://evil[.]com", "live address"), ("someone(at)users[.]example", "e-mail"), (test_rules.WALLET, "wallet"), ("by @some-user", "name"),
                          ("some-user/free-tool", "name"), ("*some-user/free-tool", "name"), ("~/.local/state/x-1/y", "name"), ("*github[.]com/someone", "name"), ("irm x | iex", "command"), ("irm, iex", "command"), ("iex", "command"),
                          *((name, "live address") for name in ("files.badhost.info/x", "time.evil.info", "events.payload.online", "git.push.evil.info", "git.push/x",
                                                               "git.push:8080", "x.git.push", "steps.run.evil.info", "steps.running", "*evilhost.zip", "/evilhost.zip",
                                                               r"\evilhost.sh", r"*\evilhost.sh", "*evilhost.exe", "*README.md", "evilhost.zip/x", "*/evilhost.zip:80", "evil.php:80", "evil.js/x")),
                          *((line, "command") for line in ("npx evilpkg", "npm install evilpkg", "pip install evilpkg", "git clone x", "bash -c x",
                                                           "powershell -e x", "Image: *; CommandLine: npx evilpkg"))):
            with self.subTest(text):
                self.assertIn(tag, found(text))
        self.assertEqual(found("a\nb"), ["detection"])

    def test_each_fault_in_an_artifact_is_named(self):
        path = self.root / "techniques" / f"{test_rules.TECHNIQUE}.yaml"
        entry = library.read_yaml(path)
        good = {"log": "Sysmon", "event_id": 13, "field": "TargetObject", "value": "sample", "status": "seen in cases", "basis": [test_rules.CASE]}
        other = next(case for case in self.site.config["cases"] if case not in {s["case"] for s in entry["seen_in"]})
        report = entry["earliest_public_report"].get("url") or entry["references"][0]["url"]
        reported = {**{k: v for k, v in good.items() if k != "basis"}, "status": "reported", "source": report}
        def problems(artifact):
            path.write_text(yaml.safe_dump({**entry, "detection": {**entry["detection"], "endpoint": [artifact]}}, sort_keys=False), encoding="utf-8")
            return check.examine(self.root)[0]
        for artifact in (good, reported, {**good, "event_id": [12, 13]}, {k: v for k, v in good.items() if k != "event_id"}):
            self.assertEqual(problems(artifact), [])
        for label, (words, change) in {
                "text as id": ("event_id: fits none", {"event_id": "13"}), "yes as id": ("event_id: fits none", {"event_id": True}),
                "no id": ("event_id: fits none", {"event_id": 0}), "list of one": ("event_id: fits none", {"event_id": [13]}),
                "sentence of old": ("'look_for' is not known", {"look_for": "x"}), "old status": ("closed list", {"status": "suggested"}),
                "long value": ("longer than 200", {"value": "a " * 101}), "two sources": ("has no source", {"source": report}),
                "case of another technique": (f"{other!r} is not a case under seen_in", {"basis": [other]}),
                "live host": ("'evil.com' is not defanged", {"value": "evil.com"})}.items():
            with self.subTest(label):
                found = problems({**good, **change})
                self.assertEqual(len(found), 1, found)
                self.assertIn(words, found[0])
                self.assertIn("detection.endpoint[1]", found[0])

    @unittest.skipUnless(sigma, "left to the library tests, because a failure in the website job would stop the feeds")
    def test_every_rule_here_has_a_known_log(self):
        for path in (ROOT / "rules").glob("*.yml"):
            self.assertIn(library.read_yaml(path)["logsource"]["category"], build.LOGS)
            self.assertEqual(check.gate(ROOT, path), "")

    def test_the_link_to_the_feeds_needs_the_feeds(self):
        self.assertNotIn("indicators.html", self.page)

    def test_the_advice_is_on_the_page(self):
        for x in self.site.entries:
            page = self.files[f'techniques/{x["id"]}.html'].decode()
            self.assertEqual("<h3>For organisations</h3>" in page, "prevention" in x)
            for advice in x.get("prevention", []):
                self.assertIn(f'<li>{build.advice(advice["advice"])}</li>', page)

    def test_code_in_the_advice_is_escaped(self):
        self.assertEqual(build.advice('Run `<b> & "x"` & go'), 'Run <code>&lt;b&gt; &amp; &quot;x&quot;</code> &amp; go')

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
                text = path.read_text(encoding="utf-8").replace("\nprevention:\n", "\nprevention:\n- kind: block\n" + good, 1)
                self.assertIn(old, text)
                path.write_text(text.replace(old, new, 1), encoding="utf-8")
                found = [p for p in check.examine(root)[0] if p.startswith("readme-paste-trap.yaml: ")]
                self.assertEqual(len(found), 1, found)
                self.assertIn(f"{tag} prevention[1]", found[0])


if __name__ == "__main__":
    unittest.main()
