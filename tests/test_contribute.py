"""What a stranger sends stays inside its limits: the template, the label, the feeds and rules, the forms and the workflows."""
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
import build  # noqa: E402
import check  # noqa: E402
import library  # noqa: E402
import test_feed  # noqa: E402
import test_rules  # noqa: E402

LABEL = "Based on a public report, not verified in a Groundwork case"
TEMPLATE = ROOT / "templates/technique.yaml"
CANARY = "canarytext"
# What a contributor writes into the open fields of the template.
FILLED = {
    "id": "sample-technique", "name": "Sample Technique", "summary": f"A sample with the word {CANARY}.", "stage[1]": "run", "github_feature[1]": "readme",
    "feature_abused": "The README tells the visitor what to do.", "target[1]": "software-seekers", "repository_role": "lure",
    "route[1].step": "README", "route[1].where": "github", "route[2].step": "Download page", "route[2].where": "elsewhere",
    "route[3].step": "Program", "route[3].where": "device", "what_the_visitor_sees": "A page that offers a program.",
    "how_it_works[1]": "The visitor reads the page.", "how_it_works[2]": "The visitor starts the program.",
    "detection.repository[1].look_for": f"A README with the word {CANARY}.", "detection.endpoint[1].look_for": "A new program in the downloads folder.",
    "honest_lookalikes[1]": "Many honest projects offer a program.", "for_visitors.how_to_tell[1]": "The program sits on another host.",
    "for_visitors.what_to_do[1]": "Delete the file.", "references[1].title": "A Sample Report", "references[1].publisher": "Sample Research",
    "references[1].date": "2026-12-01", "references[1].url": f"https://www.jamf.com/{CANARY}", "references[1].about": "The report shows one lure.",
    "limits[1]": "It is not known how many people saw the page.", "created": "2026-12-23", "updated": "2026-12-23",
}


def fill(value, where=""):
    """The template with each open field replaced, and with nothing else changed."""
    if isinstance(value, dict):
        return {k: fill(v, f"{where}.{k}" if where else k) for k, v in value.items()}
    if isinstance(value, list):
        return [fill(v, f"{where}[{i + 1}]") for i, v in enumerate(value)]
    return FILLED[where] if isinstance(value, str) and check.UNFILLED in value else value


class Contribute(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name) / "copy"
        shutil.copytree(ROOT, self.root, ignore=shutil.ignore_patterns(".git", "internal", "__pycache__"))
        self.entry = fill(library.read_yaml(TEMPLATE))

    def save(self, entry=None, folder="techniques", name="sample-technique.yaml"):
        path = self.root / folder / name
        path.write_text(yaml.safe_dump(entry or self.entry, sort_keys=False, allow_unicode=True), encoding="utf-8")
        return path

    def problems(self):
        return check.examine(self.root)[0]

    # --- the template

    def test_the_template_passes_once_it_is_filled_in(self):
        open_fields = {where for where, text in library.strings(library.read_yaml(TEMPLATE)) if check.UNFILLED in text}
        self.assertEqual(open_fields, set(FILLED))
        self.save()
        problems, count = check.run(ROOT)
        self.assertEqual(check.run(self.root), (problems, count + 1))

    def test_an_open_field_is_named(self):
        shutil.copy(TEMPLATE, self.root / "techniques/sample-technique.yaml")
        found = "\n".join(self.problems())
        for where in FILLED:
            self.assertIn(f"sample-technique.yaml: [template] {where}: still holds the text of the template", found)

    def test_the_template_lists_the_values_of_the_schema(self):
        schema, text = library.load(ROOT)[1], TEMPLATE.read_text(encoding="utf-8")
        for name in ("stage", "github_feature", "target", "repository_role", "where"):
            for value in library.closed_list(schema, name):
                self.assertRegex(text, rf"(?m)^# .*(?<![\w-]){value}(?![\w-])")

    def test_the_loader_reads_only_the_folder_of_the_techniques(self):
        before = build.render(self.root)
        self.save(folder="templates")
        self.save(folder="templates", name="technique.yaml")
        (self.root / "templates/sample-rule.yml").write_text(test_rules.RULE)
        self.assertEqual({p.parent.name for p, _ in library.load(self.root)[2]}, {"techniques"})
        self.assertEqual(build.render(self.root), before)

    def test_a_file_that_would_be_passed_over_is_named(self):
        self.save(name="other.yml")
        (self.root / "techniques/link.yaml").symlink_to(self.save(folder="templates"))
        (self.root / "techniques/folder").mkdir()
        found = [p for p in self.problems() if p.startswith("[file]")]
        self.assertEqual([p.split(":")[0] for p in found], [f"[file] techniques/{n!r}" for n in ("folder", "link.yaml", "other.yml")])

    def test_a_file_name_cannot_write_a_line_of_its_own(self):
        for folder in ("techniques", "rules"):
            (self.root / folder / "a\n::error::b.yaml").write_text("id: [")
        for text in check.run(self.root)[0]:
            self.assertNotIn("\n", text)

    # --- what an entry rests on

    def test_each_limit_of_a_public_report(self):
        case = "fake-desktop-app-share-links"
        faults = {
            "seen in cases": (("[evidence] detection.repository",), lambda x: x["detection"]["repository"][0].update(status="seen in cases", basis=[case])),
            "seen in cases without a basis": (("[evidence] detection.repository", "[schema] detection.repository"),
                                              lambda x: x["detection"]["repository"][0].update(status="seen in cases")),
            "basis on a suggested check": (("[evidence] detection.repository", "[schema] detection.repository"), lambda x: x["detection"]["repository"][0].update(basis=[case])),
            "a case": (("[evidence] seen_in",), lambda x: x["seen_in"].append({"case": case, "source": "case-page", "dates": "Today", "shows": "A lure."})),
            "a rule": (("[evidence] rules",), lambda x: x.update(rules=[{"name": "readme-paste-trap-hidden-runner", "about": "A sentence."}])),
            "level of a case": (("[evidence] evidence_level",), lambda x: x.update(evidence_level="followed")),
            "no report": (("[evidence] references",), lambda x: x.update(references=[])),
            "report without a title": (("[evidence] references",), lambda x: x["references"][0].pop("title")),
            "report without an address": (("[schema] references[1]",), lambda x: x["references"][0].pop("url")),
            "report on another host": (("[live address] references[1].url",), lambda x: x["references"][0].update(url="https://evil.example/a")),
            "report on a host that ends like a listed one": (("[live address] references[1].url",), lambda x: x["references"][0].update(url="https://www.jamf.com.evil.example/a")),
            "report without https": (("[schema] references[1].url",), lambda x: x["references"][0].update(url="http://www.jamf.com/a")),
            "one check": (("[evidence] detection",), lambda x: x["detection"].update(endpoint=[])),
            "unknown source": (("[schema] evidence_source",), lambda x: x.update(evidence_source="a friend")),
            "empty source": (("[schema] evidence_source",), lambda x: x.update(evidence_source=None)),
            "no source": (("[evidence] seen_in", "[evidence] evidence_level"), lambda x: x.pop("evidence_source")),
            "draft": (("[schema] status",), lambda x: x.update(status="draft")),
            "hidden sign": (("[text] name",), lambda x: x.update(name="Sam\u200bple")),
            "turned text": (("[text] name",), lambda x: x.update(name="Sam\u202eple")),
            "long text": (("[text] name",), lambda x: x.update(name="a" + "-" * 1500)),
        }
        for label, (tags, change) in faults.items():
            with self.subTest(label):
                entry = json.loads(json.dumps(self.entry))
                change(entry)
                self.save(entry)
                found = self.problems()
                self.assertEqual(len(found), len(tags), found)
                for tag in tags:
                    self.assertTrue(any(p.startswith(f"sample-technique.yaml: {tag}") for p in found), found)

    def test_advice_that_rests_on_a_case_is_refused(self):
        self.assertEqual(list(check.evidence_problems(self.entry)), [])
        self.entry["prevention"] = [{"kind": "block", "advice": "Block the file.", "basis": ["fake-desktop-app-share-links"]}]
        self.save()
        self.assertEqual(self.problems(), ["sample-technique.yaml: [evidence] prevention: an entry based on a public report has no prevention"])

    def test_an_entry_with_a_case_keeps_its_rule(self):
        path = self.root / "techniques/hot-swap.yaml"
        text = path.read_text(encoding="utf-8")
        entry = library.read_yaml(path)
        for change, words in (({"seen_in": []}, "seen_in: needs a Groundwork case"), ({"evidence_level": "reported"}, "evidence_level: 'reported' is only"),
                              ({"evidence_source": "public-report"}, "seen_in: must be empty")):
            with self.subTest(words):
                self.save({**entry, **change}, name="hot-swap.yaml")
                self.assertTrue(any(words in p for p in self.problems()), self.problems())
        path.write_text(text, encoding="utf-8")
        self.assertEqual(self.problems(), [])
        self.assertFalse([x["id"] for _, x in library.load(ROOT)[2] if not library.from_report(x) and not x["seen_in"]])

    def test_broken_yaml_is_named_with_its_file_and_line(self):
        for text, words in (("id: a\nid: b\n", "line 2: key 'id' appears twice"), ("id: a: b\n", "line 1: mapping values are not allowed here"),
                            ("id: &x a\nname: *x\n", "line 2: an alias (*) is not allowed"), ("? [a]\n: b\n", "TypeError, this is not plain YAML text"),
                            ("[" * 1500, "RecursionError, this is not plain YAML text")):
            with self.subTest(words):
                (self.root / "techniques/sample-technique.yaml").write_text(text)
                self.assertEqual(self.problems(), [f"[yaml] sample-technique.yaml: {words}"])

    # --- the label

    def test_the_label_is_on_the_page_and_no_case_is_claimed(self):
        self.save()
        files = build.render(self.root)
        page = files["techniques/sample-technique.html"].decode()
        self.assertIn(f'<p class="note">{LABEL}: <a href="https://www.jamf.com/{CANARY}" rel="noopener noreferrer">A Sample Report</a>', page)
        for text in ("Sightings", "In at least one case", "The cases do not", "Download this Sigma rule"):
            self.assertNotIn(text, page)
        reported = {x["id"] for _, x in library.load(self.root)[2] if library.from_report(x)}
        self.assertIn("sample-technique", reported)
        for name in ("index.html", "coverage.html"):
            self.assertEqual(files[name].decode().count(LABEL), len(reported), name)
        self.assertEqual({x["id"] for x in json.loads(files["entries.json"])["entries"] if "evidence_source" in x}, reported)
        for name, data in files.items():
            if name.startswith("techniques/"):
                self.assertEqual(LABEL in data.decode(), pathlib.Path(name).stem in reported, name)

    def test_a_link_in_the_label_is_escaped(self):
        self.entry["references"][0]["title"] = "'><script>alert(1)</script>"
        self.save()
        self.assertNotIn("<script", build.render(self.root)["techniques/sample-technique.html"].decode())

    # --- the pages for contributors

    def test_the_contribute_page_leads_to_files_that_exist(self):
        files = build.render(ROOT)
        page, repo = files["contribute.html"].decode(), library.load(ROOT)[0]["repository_url"]
        self.assertIn(LABEL, page)
        paths = re.findall(re.escape(repo) + r'/([^"]+)"', page)
        self.assertEqual(len(paths), 6)
        for path in paths:
            form = path.removeprefix("issues/new?template=")
            self.assertTrue((ROOT / ".github/ISSUE_TEMPLATE" / form if form != path else ROOT / path.removeprefix("blob/main/")).is_file(), path)
        for name, data in files.items():
            if name.endswith(".html"):
                self.assertIn('contribute.html"', data.decode(), name)
        self.assertIn('id="report"', files["about.html"].decode())

    def test_issue_forms(self):
        folder = ROOT / ".github/ISSUE_TEMPLATE"
        self.assertEqual({p.name for p in folder.iterdir()}, {"config.yml", "technique.yml", "rule.yml", "correction.yml"})
        config = library.read_yaml(folder / "config.yml")
        self.assertIs(config["blank_issues_enabled"], False)
        self.assertTrue(all(x["url"].startswith(("https://docs.github.com/", "https://bounty.github.com/")) for x in config["contact_links"]))
        for name in ("technique", "rule", "correction"):
            with self.subTest(name):
                data = library.read_yaml(folder / f"{name}.yml")
                self.assertLessEqual(set(data), {"name", "description", "title", "body"})
                intro, *fields = data["body"]
                for word in ("live addresses", "commands that can be run", "stolen data", "e-mail addresses of possible victims"):
                    self.assertIn(word, intro["attributes"]["value"])
                for key in ([f["id"] for f in fields], [f["attributes"]["label"] for f in fields]):
                    self.assertEqual(len(key), len(set(key)))
                self.assertEqual(fields[-1]["type"], "checkboxes")
                self.assertTrue(all(option["required"] is True for option in fields[-1]["attributes"]["options"]))

    # --- the workflows

    def test_a_pull_request_has_nothing_to_publish_with(self):
        """Nothing here stops a pull request that changes a workflow file: for that, GitHub gives a fork a token that can only read."""
        folder = ROOT / ".github/workflows"
        self.assertEqual({p.name for p in folder.iterdir()}, {"libraries.yml", "website.yml"})
        expressions = set()
        for path in folder.iterdir():
            text, data = path.read_text(encoding="utf-8"), library.read_yaml(path)
            self.assertLessEqual(set(data[True]), {"push", "pull_request", "workflow_dispatch", "schedule"})    # YAML reads the key `on` as true
            self.assertEqual(data["permissions"], {"contents": "read"})
            self.assertNotIn("secrets", text)
            expressions |= set(re.findall(r"\$\{\{\s*(.*?)\s*\}\}", text))
            for name, job in data["jobs"].items():
                if "permissions" in job:
                    self.assertEqual((path.name, name), ("website.yml", "publish"))
                for step in job["steps"]:
                    self.assertNotIn("${{", step.get("run", ""))
                    self.assertNotIn("continue-on-error", step)
                    if "uses" in step:
                        self.assertRegex(step["uses"], r"^actions/[a-z-]+@[0-9a-f]{40}$")
                    if step.get("uses", "").startswith("actions/checkout@"):
                        self.assertIs(step["with"]["persist-credentials"], False)
        self.assertEqual(expressions, {"github.ref", "steps.site.outputs.rules", "steps.deployment.outputs.page_url",
                                       "!cancelled() && needs.build.outputs.rules == 'left-out'"})
        jobs = library.read_yaml(folder / "website.yml")["jobs"]
        self.assertEqual(jobs["publish"]["if"], "github.ref == 'refs/heads/main' && github.event_name != 'pull_request'")
        self.assertEqual(jobs["publish"]["environment"]["name"], "github-pages")
        self.assertEqual(jobs["publish"]["permissions"], {"pages": "write", "id-token": "write"})
        # The hourly build leaves a bad rule out and goes on, so this step may stop only a pull request.
        steps = jobs["build"]["steps"]
        step, = [s for s in steps if "check.py" in s.get("run", "")]
        self.assertEqual((step["if"], step["run"]), ("github.event_name == 'pull_request'", "python check.py --cases ../groundwork"))
        self.assertLess(steps.index(step), [i for i, s in enumerate(steps) if "unittest" in s.get("run", "")][0])

    def test_the_check_ends_with_plain_words(self):
        self.entry["name"] = "See bad-host.cc"
        self.save()
        result = subprocess.run([sys.executable, str(ROOT / "check.py"), "--root", str(self.root)], capture_output=True, text=True)
        self.assertEqual((result.returncode, result.stderr), (1, ""))
        self.assertIn("sample-technique.yaml: [live address] name: 'bad-host.cc' is not defanged", result.stdout)
        self.assertIn("CONTRIBUTING.md explains the rules.", result.stdout)


class Boundary(test_feed.FeedTest):
    """Nothing of an entry based on a public report, or of a template, is in feed/ or rules/."""
    def setUp(self):
        super().setUp()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name) / "copy"
        shutil.copytree(ROOT, self.root, ignore=shutil.ignore_patterns(".git", "internal", "__pycache__"))
        self.bad_rules = check.examine(self.root)[1]

    def kept(self):
        files = build.render(self.root, self.repo, self.bad_rules)
        return files, {k: v for k, v in files.items() if k.startswith(("feed/", "rules/"))}

    def test_feed_and_rules_stay_the_same(self):
        _, before = self.kept()
        self.assertTrue(any(k.startswith("rules/") for k in before) and "feed/all.csv" in before)
        entry = fill(library.read_yaml(TEMPLATE))
        # As bad as an entry can be: it names a rule file of its own and one that is there. The build is asked without the check.
        entry["updated"] = "2099-01-01"
        entry["rules"] = [{"name": "canary-rule", "about": CANARY}, {"name": "readme-paste-trap-hidden-runner", "about": CANARY}]
        for folder in ("techniques", "templates"):
            (self.root / folder / "sample-technique.yaml").write_text(yaml.safe_dump(entry), encoding="utf-8")
        (self.root / "rules/canary-rule.yml").write_text(test_rules.RULE.replace("PLANT", CANARY))
        (self.root / "templates/canary-rule.yml").write_text(test_rules.RULE.replace("PLANT", CANARY))
        files, after = self.kept()
        self.assertEqual(after, before)
        for name, data in after.items():
            self.assertNotIn(CANARY, data.decode(), name)
        self.assertIn(CANARY, files["techniques/sample-technique.html"].decode())
        self.assertNotIn("<h2>Rules</h2>", files["techniques/sample-technique.html"].decode())
        # The check refuses the entry, and the rule file counts as one that no entry shows.
        problems, bad_rules, _ = check.examine(self.root)
        self.assertEqual([p for p in problems if "[evidence]" not in p], [])
        self.assertIn("[rule] no entry shows this rule", bad_rules["canary-rule.yml"])


# Only the set-up of the feed tests is wanted here, not a second run of them.
for _name in [n for n in dir(test_feed.FeedTest) if n.startswith("test_")]:
    setattr(Boundary, _name, None)


if __name__ == "__main__":
    unittest.main()
