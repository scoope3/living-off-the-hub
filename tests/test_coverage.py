"""The Coverage page, the advice for organisations, and samples for every detection rule."""
import copy
import json
import pathlib
import re
import shutil
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import build  # noqa: E402
import check  # noqa: E402
import library  # noqa: E402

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
        for path in sorted((ROOT / "rules").glob("*.yml")):
            yield path.stem, library.read_yaml(path), library.read_yaml(ROOT / "tests/samples" / f"{path.stem}.yaml")

    @unittest.skipUnless(sigma, "left to the library tests, because a failure in the website job would stop the feeds")
    def test_every_rule_has_samples_and_every_sample_a_rule(self):
        self.assertEqual({p.stem for p in (ROOT / "rules").iterdir()}, {p.stem for p in (ROOT / "tests/samples").iterdir()})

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


class Coverage(unittest.TestCase):
    def setUp(self):
        self.site = build.Site(ROOT, left_out=check.examine(ROOT)[1])
        self.files = build.render(ROOT, left_out=check.examine(ROOT)[1])
        self.page = self.files["coverage.html"].decode()

    def test_the_table_holds_the_counts_of_the_entries(self):
        rows = re.findall(r'<tr role="row"><th role="rowheader".*?</tr>', self.page)
        self.assertEqual(len(rows), len(self.site.entries))
        exported = {x["id"]: x["coverage"] for x in json.loads(self.files["entries.json"])["entries"]}
        for row, x in zip(rows, self.site.entries):
            with self.subTest(x["id"]):
                self.assertIn(f'href="techniques/{x["id"]}.html"', row)
                cells = re.findall(r"<span>([^<]*)</span></td>", row)
                self.assertEqual(len(cells), len(build.SLOT_ORDER) + 1)
                for slot, cell in zip(build.SLOT_ORDER, cells):
                    seen = [c["status"] for c in x["detection"][slot]].count("seen in cases")
                    suggested = len(x["detection"][slot]) - seen
                    self.assertEqual(exported[x["id"]][slot], {"seen_in_cases": seen, "suggested": suggested})
                    self.assertEqual("seen" in cell, bool(seen))
                    self.assertEqual("suggested" in cell, bool(suggested))
                    self.assertEqual(sum(map(int, re.findall(r"\d+", cell))), seen + suggested)
                    self.assertEqual(cell in ("gap", "none"), not x["detection"][slot])
                self.assertEqual(exported[x["id"]]["rules"], len(x.get("rules", [])))
                self.assertIn(cells[-1], [str(len(x["rules"]))] if "rules" in x else ["gap", "none"])

    def test_techniques_without_a_step_on_the_device_say_so(self):
        without = {x["id"] for x in self.site.entries if not self.site.on_device(x)}
        self.assertLessEqual({"hot-swap", "leftover-forks", "sleeper-accounts", "star-stuffing"}, without)
        for x in self.site.entries:
            page = self.files[f'techniques/{x["id"]}.html'].decode()
            self.assertEqual("The technique itself takes place off the device" in page, x["id"] in without and "rules" not in x)
            self.assertIn("<h2>Coverage</h2>", page)

    @unittest.skipUnless(sigma, "left to the library tests, because a failure in the website job would stop the feeds")
    def test_every_rule_is_listed_with_its_log(self):
        for name, path in self.site.rules.items():
            rule = library.read_yaml(path)
            self.assertIn(f"<h3>{build.e(rule['title'])}</h3>", self.page)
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
