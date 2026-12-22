"""Build the feed from a small case repository and read it the way a subscriber does."""
import csv
import io
import json
import pathlib
import posixpath
import re
import subprocess
import sys
import tempfile
import unittest
import uuid

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import build  # noqa: E402
import feed  # noqa: E402

HEAD = "type,value,evidence_types,scopes,role,description,linked_to,recorded,details,source,source_detail\n"
ROWS = [("domain", "bad.example", "domain", True, ["malicious-activity"]), ("ip", "8.8.4.4", "ip-dst", False, ["x"]),
        ("email", "someone@example.org", "email-src", False, ["x"]), ("url", "https://github.com/a/<b>", "url", True, ["malicious-activity"])]

IDS = [f"indicator--{uuid.UUID(int=i)}" for i in range(3)] + ["indicator--000000000028472594217799074"]


class FeedTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = pathlib.Path(self.tmp.name)
        (self.repo / "cases/one").mkdir(parents=True)
        (self.repo / "feed").mkdir()
        (self.repo / "cases/one/index.md").write_text("# Case one\n")
        self.write(ROWS)
        stix = [{"type": "indicator", "id": IDS[i], "name": f"{t} {v}", "labels": labels, "created": "2026-01-01T00:00:00.000Z"}
                for i, (t, v, _, _, labels) in enumerate(ROWS)]
        misp = [{"type": m, "category": "Network activity", "value": v, "to_ids": ids} for _, v, m, ids, _ in ROWS]
        (self.repo / "feed/2026-01-01.stix2.json").write_text(json.dumps({"objects": stix}))
        (self.repo / "feed/2026-01-01.misp.json").write_text(json.dumps({"Event": {"Attribute": misp}}))
        self.git("init", "-q")
        self.commit("2026-01-01T00:00:00Z")

    def git(self, *args, **more):
        subprocess.run(["git", "-C", str(self.repo), "-c", "user.name=t", "-c", "user.email=t@example.org", *args], check=True, **more)

    def commit(self, day):
        self.git("add", "-A")
        self.git("commit", "-qm", "x", env={"GIT_COMMITTER_DATE": day, "GIT_AUTHOR_DATE": day, "PATH": "/usr/bin:/bin:/usr/local/bin"})

    def write(self, rows):
        body = "".join(f"{t},{v},e,operator,role,words,,2026-01-01,,readme,\n" for t, v, *_ in rows)
        (self.repo / "cases/one/indicators.csv").write_text(HEAD + body)

    def files(self):
        return {k: v.decode() for k, v in build.render(ROOT, self.repo).items()}

    def test_every_form(self):
        files = self.files()
        manifest = json.loads(files["feed/misp/manifest.json"])
        (key, meta), = manifest.items()
        event = json.loads(files[f"feed/misp/{key}.json"])["Event"]
        self.assertEqual((event["uuid"], event["timestamp"], event["info"]), (key, meta["timestamp"], meta["info"]))
        marks = {a["value"]: a["to_ids"] for a in event["Attribute"] if a["type"] != "link"}
        self.assertEqual(marks, {v: ids for _, v, _, ids, _ in ROWS})
        bundle = json.loads(files["feed/stix/bundle.json"])["objects"]
        self.assertEqual({o["name"] for o in bundle}, {"Case one", "domain bad.example", "url https://github.com/a/<b>"})
        self.assertEqual(bundle[0]["object_refs"], sorted([IDS[0], f"indicator--{uuid.uuid5(feed.NS, IDS[3])}"]))
        self.assertEqual(files["feed/hosts.txt"], "bad.example\n")
        self.assertEqual(len(list(csv.DictReader(io.StringIO(files["feed/indicators.csv"])))), 4)

    def test_page_shows_no_indicator_and_has_no_search(self):
        files = self.files()
        page = files["indicators.html"]
        for text in ("a/<b>", "a/&lt;b&gt;", "someone@", "bad.example", "bad[.]example"):
            self.assertNotIn(text, page)
        for path in ("feed/misp/manifest.json", "feed/stix/bundle.json", "feed/indicators.csv", "feed/hosts.txt"):
            self.assertIn(f'href="{path}"', page)
            self.assertIn(path, files)
        for name, text in files.items():
            if name.endswith(".html"):
                for tag in ("<script", "<form", "<select", "<input", "<button"):
                    self.assertNotIn(tag, text, name)

    def test_every_address_on_the_feeds_page_opens(self):
        """A person who opens the printed MISP address gets a page, not GitHub's 404."""
        files, base = self.files(), "https://scoope3.github.io/living-off-the-hub/"
        shown = re.findall(re.escape(base) + r"([^<\"]+)</a>", files["indicators.html"])
        self.assertEqual(len(shown), 4)
        for path in shown:
            self.assertTrue(path in files or path + "/index.html" in files, path)
        for link in re.findall(r'href="([^"#:]+)"', files["feed/misp/index.html"]):
            self.assertIn(posixpath.normpath("feed/misp/" + link), files)

    def test_withdrawn_row_leaves_and_event_gets_newer(self):
        before = self.files()
        self.write(ROWS[1:])
        self.commit("2099-01-01T00:00:00Z")
        after = self.files()
        self.assertNotIn("bad.example", after["feed/misp/" + next(iter(json.loads(after["feed/misp/manifest.json"]))) + ".json"])
        self.assertNotIn("bad.example", after["feed/stix/bundle.json"] + after["feed/hosts.txt"] + after["feed/indicators.csv"])
        old, new = (json.loads(x["feed/misp/manifest.json"]) for x in (before, after))
        self.assertEqual(list(old), list(new))
        self.assertGreater(int(next(iter(new.values()))["timestamp"]), int(next(iter(old.values()))["timestamp"]))

    def test_withdrawn_is_sent_as_deleted_without_its_value(self):
        def attributes():
            event = next(v for k, v in self.files().items() if k.startswith("feed/misp/") and '"Event"' in v)
            return {a["uuid"]: a for a in json.loads(event)["Event"]["Attribute"]}
        self.assertFalse([a for a in attributes().values() if a.get("deleted")])
        old = next(a for a in attributes().values() if a["value"] == "bad.example")
        self.write(ROWS[1:])
        self.commit("2099-01-01T00:00:00Z")
        now = attributes()[old["uuid"]]
        self.assertEqual((now["deleted"], now["to_ids"], now["value"]), (True, False, "deleted"))
        self.assertGreater(int(now["timestamp"]), int(old["timestamp"]))
        self.write(ROWS)
        self.commit("2099-01-02T00:00:00Z")
        self.assertIs(attributes()[old["uuid"]]["deleted"], False)

    def test_emptied_case_still_sends_its_deletions(self):
        (self.repo / "cases/two").mkdir()
        (self.repo / "cases/two/index.md").write_text("# Case two\n")
        (self.repo / "cases/two/indicators.csv").write_text(HEAD + "domain,bad.example,e,operator,role,words,,2026-01-01,,readme,\n")
        self.commit("2099-01-01T00:00:00Z")
        for change in (lambda: (self.repo / "cases/two/indicators.csv").write_text(HEAD),
                       lambda: [p.unlink() for p in (self.repo / "cases/two").iterdir()]):
            change()
            self.commit("2099-01-02T00:00:00Z")
            events = [json.loads(v)["Event"] for k, v in self.files().items() if k.startswith("feed/misp/") and '"Event"' in v]
            self.assertEqual(sorted(sum(a.get("deleted", False) for a in x["Attribute"]) for x in events), [0, 1])

    def test_broken_old_row_does_not_stop_later_builds(self):
        path = self.repo / "cases/one/indicators.csv"
        good = path.read_text()
        path.write_text(good + "url\n")
        self.commit("2099-01-01T00:00:00Z")
        path.write_text(good)
        self.commit("2099-01-02T00:00:00Z")
        self.files()

    def test_ordinary_at_signs_pass(self):
        path = self.repo / "cases/one/indicators.csv"
        path.write_text(path.read_text().replace(",words,", ",fetched axios@1.14.1 and https://medium.com/@user/post.html,"))
        self.files()

    def test_report_keeps_its_created_time(self):
        def report():
            return json.loads(self.files()["feed/stix/bundle.json"])["objects"][0]
        before = report()
        self.write(ROWS[1:])
        self.commit("2099-01-01T00:00:00Z")
        after = report()
        self.assertEqual((before["id"], before["created"]), (after["id"], after["created"]))
        self.assertGreater(after["modified"], before["modified"])

    def test_changed_mark_makes_the_event_newer(self):
        def stamp():
            return int(next(iter(json.loads(self.files()["feed/misp/manifest.json"]).values()))["timestamp"])
        before, path = stamp(), self.repo / "feed/2026-01-01.misp.json"
        path.write_text(path.read_text().replace('"to_ids": true', '"to_ids": false'))
        self.commit("2099-01-01T00:00:00Z")
        self.assertGreater(stamp(), before)

    def test_old_marks_do_not_count_for_context_rows(self):
        path = self.repo / "feed/2026-01-01.misp.json"
        path.write_text(path.read_text().replace('"to_ids": false', '"to_ids": true'))
        rows = (self.repo / "cases/one/indicators.csv")
        rows.write_text(rows.read_text().replace("bad.example,e,", "bad.example,same_page_host,"))
        self.commit("2026-01-02T00:00:00Z")
        files = self.files()
        event = next(v for k, v in files.items() if k.startswith("feed/misp/") and "Event" in v)
        marks = {a["value"]: a["to_ids"] for a in json.loads(event)["Event"]["Attribute"]}
        self.assertEqual((marks["bad.example"], marks["someone@example.org"]), (False, False))
        self.assertNotIn("bad.example", files["feed/hosts.txt"] + files["feed/stix/bundle.json"])

    def test_bad_input_stops_the_build(self):
        for rows in ([], [("domain", "=1+1", "", True, [])], [("url", " =1+1", "", True, [])], [("url", "\uff1d1", "", True, [])],
                     [("url", "a\u202eb", "", True, [])], [("domain", "github.com", "", True, [])], [("domain", "vercel.app", "", True, [])], [("ip", "224.0.0.1", "", True, [])], [("domain", "x y#z", "", True, [])],
                     [("ip", "0.0.0.0/0", "", True, [])], [("url", "https://x.example/a@b.example", "", True, [])], [("strange", "x", "", True, [])]):
            with self.subTest(rows):
                self.write(rows)
                self.assertRaises(ValueError, self.files)


if __name__ == "__main__":
    unittest.main()
