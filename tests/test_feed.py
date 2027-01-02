"""Build the feed from a small case repository and read it the way a subscriber does."""
import contextlib
import csv
import importlib.util
import io
import json
import os
import pathlib
import posixpath
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import build  # noqa: E402
import check  # noqa: E402
import feed  # noqa: E402
import format_time  # noqa: E402
import history  # noqa: E402
import master  # noqa: E402

BAD = check.findings(ROOT)    # the feeds go out without these entries and rules, so they fail no test here
HEAD = "type,value,evidence_types,scopes,role,description,linked_to,recorded,details,source,source_detail\n"
ROWS = [("domain", "bad.example", "domain", True, ["malicious-activity"]), ("ip", "8.8.4.4", "ip-dst", False, ["x"]),
        ("email", "someone@example.org", "email-src", False, ["x"]), ("url", "https://github.com/a/<b>", "url", True, ["malicious-activity"]),
        ("package", "pypi:some-tool", "other", False, ["malicious-activity"]),
        ("contract_address", "0xc0", "other", False, ["malicious-activity"]), ("crypto_address", "0xa1", "other", False, ["malicious-activity"])]
EVIDENCE = {"domain": "stealer_c2", "ip": "same_page_host", "email": "lure_commit_author", "url": "lure_repo", "package": "malicious_package",
            "contract_address": "resolver_contract", "crypto_address": "deployer_wallet"}

IDS = [f"indicator--{uuid.uuid5(feed.NS, str(i))}" for i in range(3)] + ["indicator--000000000028472594217799074", *(f"indicator--{uuid.uuid5(feed.NS, str(i))}" for i in (4, 5, 6))]

STIX = {"spec_version": "2.1", "created": "2026-01-01T00:00:00.000Z", "modified": "2026-01-01T00:00:00.000Z",
        "valid_from": "2026-01-01T00:00:00.000Z", "pattern_type": "stix", "pattern": "[domain-name:value = 'pattern.example']"}


class FeedTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = pathlib.Path(self.tmp.name)
        (self.repo / "cases/one").mkdir(parents=True)
        (self.repo / "feed").mkdir()
        (self.repo / "cases/one/index.md").write_text("# Case one\n")
        self.write(ROWS)
        stix = [{"type": "indicator", "id": IDS[i], "name": f"{t} {v}", "labels": labels, **STIX}
                for i, (t, v, _, _, labels) in enumerate(ROWS)]
        misp = [{"type": m, "category": "Network activity", "value": v, "to_ids": ids} for _, v, m, ids, _ in ROWS]
        (self.repo / "feed/2026-01-01.stix2.json").write_text(json.dumps({"objects": stix}))
        (self.repo / "feed/2026-01-01.misp.json").write_text(json.dumps({"Event": {"Attribute": misp}}))
        self.git("init", "-q")
        self.commit("2026-01-01T00:00:00Z")
        self.release("2026-12-23T03:00:00.000Z")

    def release(self, time, before=()):
        """A release of the website after the ones before it, at the newest commit of the case repository."""
        patch = mock.patch.object(feed, "RELEASES", (*before, (time, self.head())))
        patch.start()
        self.addCleanup(patch.stop)

    def head(self):
        return subprocess.run(["git", "-C", str(self.repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()

    def git(self, *args, **more):
        subprocess.run(["git", "-C", str(self.repo), "-c", "user.name=t", "-c", "user.email=t@example.org", *args], check=True, **more)

    def commit(self, day):
        self.git("add", "-A")
        self.git("commit", "-qm", "x", env={"GIT_COMMITTER_DATE": day, "GIT_AUTHOR_DATE": day, "PATH": "/usr/bin:/bin:/usr/local/bin"})

    def write(self, rows):
        body = "".join(f"{t},{v},{EVIDENCE.get(t, 'e')},operator,role,words,,2026-01-01,,readme,\n" for t, v, *_ in rows)
        (self.repo / "cases/one/indicators.csv").write_text(HEAD + body)

    def files(self):
        return {k: v.decode() for k, v in build.render(ROOT, self.repo, BAD.rules, BAD.entries).items()}

    def test_every_form(self):
        files = self.files()
        manifest = json.loads(files["feed/misp/manifest.json"])
        (key, meta), = manifest.items()
        event = json.loads(files[f"feed/misp/{key}.json"])["Event"]
        self.assertEqual((event["uuid"], event["timestamp"], event["info"]), (key, meta["timestamp"], meta["info"]))
        marks = {a["value"]: a["to_ids"] for a in event["Attribute"] if a["type"] != "link"}
        self.assertEqual(marks, {v: ids for _, v, _, ids, _ in ROWS})
        bundle = json.loads(files["feed/stix/bundle.json"])["objects"]
        self.assertEqual({o["name"] for o in bundle}, {"Case one", "domain bad.example", "url https://github.com/a/<b>", "package pypi:some-tool",
                                                      "contract_address 0xc0", "crypto_address 0xa1"})
        self.assertEqual(bundle[0]["object_refs"], sorted([IDS[0], f"indicator--{uuid.uuid5(feed.NS, IDS[3])}", *IDS[4:]]))
        self.assertEqual(files["feed/hosts.txt"], "bad.example\n")
        self.assertEqual(len(list(csv.DictReader(io.StringIO(files["feed/indicators.csv"])))), len(ROWS))

    def test_the_formats_come_first_on_the_page(self):
        files = self.files()
        page = files["indicators.html"]
        listed = ["feed/all.json", "feed/stix/all.json", "feed/all/misp/manifest.json", "feed/hosts.txt"]
        self.assertEqual(re.findall(r'href="(feed/[^"]+)"', page), [*listed, "feed/by-case/one.csv"])
        self.assertLess(page.index("feed/hosts.txt"), page.index("<h2>Threats</h2>"))
        # Subscribers of the lists by case and by type keep their addresses, though the page does not list them.
        for path in (*listed, "feed/all.csv", "feed/misp/manifest.json", "feed/stix/bundle.json", "feed/indicators.csv", "feed/by-type/repositories.csv"):
            self.assertIn(path, files)
        self.assertEqual(re.findall(r"<h[123]>([^<]+)</h[123]>", page), ["Feeds", "All indicators", "STIX 2.1", "MISP", "Host list", "Threats", "Case one"])

    def test_the_page_shows_indicators_that_nobody_can_open(self):
        page = self.files()["indicators.html"]
        self.assertIn("<code>bad[.]example</code>", page)
        self.assertIn("<code>pypi:some-tool</code>", page)
        self.assertIn("<code>someone[at]example[.]org</code>", page)
        for text in ("bad.example", "someone@", "<b>", "github.com/a/"):    # no live host, no live e-mail address and no repository by name
            self.assertNotIn(text, page)
        self.assertEqual(build.defang("pages", "https://a.example/b.c"), "hxxps://a[.]example/b[.]c")
        self.assertEqual(build.defang("ip-addresses", "2001:db8::1"), "2001[:]db8[:][:]1")
        self.assertEqual(build.defang("packages", "npm:a.b"), "npm:a.b")

    def test_every_kind_of_indicator_has_a_word_for_the_page(self):
        self.assertEqual({*build.SHOWN, "repositories"}, set(master.GROUPS))

    def test_the_warning_of_the_cases_is_read_as_ours(self):
        long = ("Author address on the earliest commit that added the lure command; the address can be forged or the account taken over, so it may belong to a victim",
                "Address on a commit that GitHub links to the account that owns the lure repository; it is not known whether this address added the lure, "
                "and the account may have been taken over, which was not checked, so it may belong to a victim",
                "Email address, or a value holding one; it can be forged or misused, so it may belong to a victim")
        for text in long:
            with self.subTest(text):
                (self.repo / "cases/one/indicators.csv").write_text(
                    HEAD + f'email,someone@example.org,lure_commit_author,operator,lure commit author address (may belong to a victim),"{text}",,2026-01-01,,readme,\n'
                    + "domain,bad.example,loader_script_host,operator,role,words,,2026-01-01,,readme,\n")
                self.commit("2099-01-01T00:00:00Z")
                files = self.files()
                self.assertFalse([name for name, data in files.items() if name.startswith("feed/") and "belong to a victim" in data])
                row, = [r for r in csv.DictReader(io.StringIO(files["feed/all.csv"])) if r["type"] == "email"]
                self.assertEqual(row["role"], "lure commit author address (probably a throwaway account)")
                self.assertEqual(row["description"], text.split(";")[0] + "; probably a throwaway account")
                self.assertIn("<td data-label=\"Role\"><div>Lure commit author address</div></td>", files["indicators.html"])

    def test_the_file_of_a_case_holds_its_rows(self):
        files = self.files()
        rows = [r for r in csv.DictReader(io.StringIO(files["feed/all.csv"])) if "one" in r["cases"].split("; ")]
        self.assertTrue(rows)
        self.assertEqual(list(csv.DictReader(io.StringIO(files["feed/by-case/one.csv"]))), rows)

    def test_every_case_with_a_text_says_what_it_does(self):
        config = build.library.settings(ROOT)[0]
        for case, threat in config["threats"].items():
            self.assertTrue(threat["about"].endswith("."), case)
            self.assertTrue(case in config["cases"] or threat["title"], case)
            self.assertLessEqual(set(threat), {"title", "about", "picture"})
            if "picture" in threat:
                self.assertIn(case, [s["case"] for s in build.library.read_yaml(ROOT / "techniques" / f'{threat["picture"]}.yaml')["seen_in"]])

    def test_no_page_shows_a_date_of_its_own(self):
        """A date on a page contradicts the date of the feeds, which changes with the cases."""
        files = self.files()
        for name, text in files.items():
            self.assertFalse(name.endswith(".html") and "last updated" in text.lower(), name)

    def test_the_json_holds_the_rows_of_the_csv(self):
        files = self.files()
        data, rows = json.loads(files["feed/all.json"]), list(csv.DictReader(io.StringIO(files["feed/all.csv"])))
        flat = [{**r, "cases": "; ".join(r["cases"]), "linked_to": feed.BAR.join(r["linked_to"])} for r in data["indicators"]]
        self.assertEqual(flat, rows)
        self.assertEqual(data["count"], len(rows))
        self.assertNotIn("", [x for r in data["indicators"] for x in r["cases"] + r["linked_to"]])

    def test_the_only_scripts_are_the_colours_and_the_filter(self):
        files = self.files()
        for name, text in files.items():
            if name.endswith(".html") and name != "logs.html":    # it only leads on to the Detection page
                filters = name == "coverage.html"
                self.assertEqual(re.findall(r"<script[^>]*>[^<]*", text),
                                 [f'<script src="{"../" * name.count("/")}assets/theme.js">'] + ['<script src="assets/filter.js">'] * filters, name)
                self.assertEqual(re.findall(r"<button[^>]*>", text), ['<button class="theme" type="button" hidden>'] + ['<button type="reset" hidden>'] * filters, name)
                self.assertEqual([text.count(tag) for tag in ("<form", "<select", "<input")], [1, 3, 1] if filters else [0, 0, 0], name)
        self.assertIn('content="0; url=coverage.html"', files["logs.html"])
        self.assertNotIn("<script", files["logs.html"])
        for said in ('addEventListener("popstate"', "event && !event.keep"):    # Back changes the form, and an address keeps its hash
            self.assertIn(said, files["assets/filter.js"])
        for name in ("assets/theme.js", "assets/filter.js"):
            self.assertNotRegex(files[name], r"(?i)https?:|fetch|XMLHttp|import|innerHTML|eval|cookie|\bsrc\b")

    def test_every_technique_stands_once_under_its_feature(self):
        page = self.files()["index.html"]
        ids = sorted(x["id"] for x in build.Site(ROOT, entries_out=BAD.entries).entries)
        self.assertEqual(sorted(re.findall(r'<h3><a href="techniques/([^"]+)\.html"', page)), ids)

    def test_every_address_on_the_feeds_page_opens(self):
        """A person who opens the printed MISP address gets a page, not GitHub's 404."""
        files, base = self.files(), "https://scoope3.github.io/living-off-the-hub/"
        shown = re.findall(re.escape(base) + r"([^<\"]+)</a>", files["indicators.html"])
        self.assertEqual(len(shown), 4)
        for path in shown:
            self.assertTrue(path in files or path + "/index.html" in files, path)
        for folder in ("feed/misp/", "feed/all/misp/"):
            for link in re.findall(r'href="([^"#:]+)"', files[folder + "index.html"]):
                self.assertIn(posixpath.normpath(folder + link), files)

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

    def test_withdrawn_has_the_newest_time_of_its_event(self):
        """A subscriber who changed the copy after the withdrawal gets the deletion with the next change of the event."""
        def times():
            found = []
            for folder, name in (("feed/misp/", "event|one"), ("feed/all/misp/", "all-event|domains")):
                event = json.loads(self.files()[f"{folder}{feed.key_of(*name.split('|'))}.json"])["Event"]
                found.append((int(event["timestamp"]), {a["value"]: int(a["timestamp"]) for a in event["Attribute"]}))
            return found
        self.add_to_day_files(("domain", "stays.example"), ("domain", "new.example"))
        self.write([*ROWS[1:], ("domain", "stays.example")])
        self.commit("2099-01-01T00:00:00Z")
        first, second = (feed.unix(f"2099-01-0{n}T00:00:00.000Z") for n in (1, 2))
        for event, found in times():
            self.assertEqual((event, found["deleted"], found["stays.example"]), (first, first, first))
        self.row("domain", "new.example")
        self.commit("2099-01-02T00:00:00Z")
        for event, found in times():  # the event is as new as its newest row, and the row that stays keeps its own time
            self.assertEqual((event, found["new.example"], found["deleted"], found["stays.example"]), (second, second, second, first))

    def test_emptied_case_still_sends_its_deletions(self):
        (self.repo / "cases/two").mkdir()
        (self.repo / "cases/two/index.md").write_text("# Case two\n")
        (self.repo / "cases/two/indicators.csv").write_text(HEAD + "domain,bad.example,stealer_c2,operator,role,words,,2026-01-01,,readme,\n")
        self.commit("2099-01-01T00:00:00Z")
        for change in (lambda: (self.repo / "cases/two/indicators.csv").write_text(HEAD),
                       lambda: [p.unlink() for p in (self.repo / "cases/two").iterdir()]):
            change()
            self.commit("2099-01-02T00:00:00Z")
            events = [json.loads(v)["Event"] for k, v in self.files().items() if k.startswith("feed/misp/") and '"Event"' in v]
            self.assertEqual(sorted(sum(a["deleted"] for a in x["Attribute"]) for x in events), [0, 2])  # the host and the link to the case page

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
        before, path = stamp(), self.repo / "cases/one/indicators.csv"
        path.write_text(path.read_text().replace("bad.example,stealer_c2,", "bad.example,decoded_server,"))
        self.commit("2099-01-01T00:00:00Z")
        self.assertGreater(stamp(), before)

    def test_old_marks_do_not_count_for_context_rows(self):
        path = self.repo / "feed/2026-01-01.misp.json"
        path.write_text(path.read_text().replace('"to_ids": false', '"to_ids": true'))
        rows = (self.repo / "cases/one/indicators.csv")
        rows.write_text(rows.read_text().replace("bad.example,stealer_c2,", "bad.example,same_page_host,"))
        self.commit("2026-01-02T00:00:00Z")
        files = self.files()
        event = next(v for k, v in files.items() if k.startswith("feed/misp/") and "Event" in v)
        marks = {a["value"]: a["to_ids"] for a in json.loads(event)["Event"]["Attribute"]}
        self.assertEqual((marks["bad.example"], marks["someone@example.org"]), (False, False))
        self.assertNotIn("bad.example", files["feed/hosts.txt"] + files["feed/stix/bundle.json"])

    def day_files(self, value, marked):
        """What the first day said of a value: for detection, or context with a sentence and without the label."""
        for name in ("stix2", "misp"):
            path = self.repo / f"feed/2026-01-01.{name}.json"
            data = json.loads(path.read_text())
            for item in data["objects"] if name == "stix2" else data["Event"]["Attribute"]:
                if name == "misp" and item["value"] == value:
                    item["to_ids"] = marked
                if name == "stix2" and item["name"].endswith(f" {value}"):
                    item.pop("description", None)
                    item.update({"labels": ["malicious-activity", "x"]} if marked else {"labels": ["x"], "description": "the match alone"})
            path.write_text(json.dumps(data))

    def test_the_evidence_of_today_decides_in_every_file(self):
        rows = self.repo / "cases/one/indicators.csv"
        clean = rows.read_text()
        for first, now, wanted, said in (
                (True, "same_page_host", False, ""), (True, "decoded_server", False, ""), (True, "decoded_server;same_page_host", False, ""),
                (True, "same_page_host;sandbox_result", False, ""), (True, "sandbox_result", False, ""), (False, "stealer_c2", True, ""),
                (False, "backdoor_c2;decoded_server", True, ""), (False, "third_party_c2", True, ""),
                (True, "same_page_host; stealer_c2 ;", True, ""), (True, "", False, "no evidence type on 1 rows: they are not for detection\n"),
                (True, "##[error]x", False, "unknown evidence type (not a plain word) on 1 rows: it marks nothing for detection\n"),
                (True, "new_type", False, "unknown evidence type new_type on 1 rows: it marks nothing for detection\n"),
                (True, "new_type;stealer_c2", True, "unknown evidence type new_type on 1 rows: it marks nothing for detection\n")):
            for kind, value, seen_as in (("domain", "bad.example", "domain-name"), ("ip", "8.8.4.4", "ipv4-addr"), ("url", "https://github.com/a/<b>", "url")):
                with self.subTest((first, now, kind)):
                    self.day_files(value, first)
                    rows.write_text(clean.replace(f"{value},{EVIDENCE[kind]},", f"{value},{now},"))
                    with contextlib.redirect_stdout(io.StringIO()) as out:
                        files = self.files()
                    self.assertEqual(out.getvalue(), said)
                    if kind != "url":
                        self.assertEqual(value in files["feed/hosts.txt"].split(), wanted)
                    for name in ("bundle", "all"):
                        objects = json.loads(files[f"feed/stix/{name}.json"])["objects"]
                        found = [o for o in objects if o.get("name") == f"{kind} {value}"]
                        self.assertEqual([(o["labels"], o.get("description")) for o in found], [(["malicious-activity", "x"], "Words. Cases: one.")] if wanted else [])
                        self.assertEqual(value in [o.get("value") for o in objects if o["type"] == seen_as], name == "all" and not wanted)
                        self.assertIn("package pypi:some-tool", [o.get("name") for o in objects])
                    for folder in ("feed/misp/", "feed/all/misp/"):
                        events = [json.loads(v)["Event"] for k, v in files.items() if k.startswith(folder) and '"Event"' in v]
                        self.assertEqual([a["to_ids"] for x in events for a in x["Attribute"] if a["value"] == value], [wanted])
                    self.assertEqual([r["warning"] for r in csv.DictReader(io.StringIO(files["feed/all.csv"])) if r["value"] == value],
                                     ["" if wanted else "not for detection"])

    def test_the_sets_that_the_history_is_read_with(self):
        wanted = ({"lure_repo", "lure_delivery_domain", "lure_page_host", "lure_page_site", "next_stage_host", "archive_path_host", "clickfix_page_host",
                   "loader_script_host", "installer_host", "remote_access_relay", "backdoor_c2", "stealer_c2", "stealer_config_c2", "third_party_c2", "dead_drop"},
                  {"same_page_host", "decoded_server", "sandbox_result"},
                  {"package": {"malicious_package"}, "contract_address": {"resolver_contract"}, "crypto_address": {"deployer_wallet"}, "sha256": {"file_hash"}})
        self.assertEqual((feed.DETECT, feed.CONTEXT, feed.OTHER), wanted,
                         "DETECT, CONTEXT and OTHER are also used to read the history. Before one of them changes, the website needs a record of the STIX ids it "
                         "has already sent. Without it, indicators vanish without being revoked, or a revoked id is live again. A new release is not enough.")
        for kind in feed.DETECT:
            self.assertTrue(feed.marked({"type": "domain", "evidence_types": kind}), kind)

    def test_evidence_decides_for_packages_contracts_and_wallets(self):
        rows = self.repo / "cases/one/indicators.csv"
        clean = rows.read_text()
        for kind, value in (("package", "pypi:some-tool"), ("contract_address", "0xc0"), ("crypto_address", "0xa1")):
            for now, said in (("same_page_host", ""), ("named_as_target", "unknown evidence type named_as_target on 1 rows: it marks nothing for detection\n")):
                with self.subTest((kind, now)):
                    rows.write_text(clean.replace(f"{value},{EVIDENCE[kind]},", f"{value},{now},"))
                    with contextlib.redirect_stdout(io.StringIO()) as out:
                        files = self.files()
                    self.assertEqual(out.getvalue(), said)
                    self.assertNotIn(f"{kind} {value}", files["feed/stix/bundle.json"] + files["feed/stix/all.json"])
                    self.assertEqual([r["warning"] for r in csv.DictReader(io.StringIO(files["feed/all.csv"])) if r["value"] == value], ["not for detection"])

    def test_what_is_no_hash_of_a_bad_file_is_unmarked(self):
        row = {"type": "sha256", "value": "a" * 64, "evidence_types": "file_hash"}
        self.assertTrue(feed.marked(row))
        for change in ({"value": "nothash"}, {"value": feed.EMPTY_FILE}, {"evidence_types": "same_page_host"}):
            self.assertFalse(feed.marked({**row, **change}), change)

    def test_the_log_takes_no_text_from_the_data(self):
        for text in ("##[error]x", "::error::x", "someone@example.org", "'x'"):
            self.assertEqual(feed.plain(text), "(not a plain word)")
        self.write([*ROWS, ("##[error]x", "odd-value", "", True, [])])
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.files()
        self.assertEqual(out.getvalue(), "unknown indicator type (not a plain word) on 1 rows: left out of every file\n")

    def test_a_host_twice_in_a_case_has_one_answer(self):
        rows = self.repo / "cases/one/indicators.csv"
        rows.write_text(rows.read_text() + "domain,bad.example,decoded_server,operator,role,words,,2026-01-01,,readme,\n")
        self.commit("2026-01-02T00:00:00Z")
        for name, text in self.files().items():
            if '"Event"' in text:
                self.assertEqual({a["to_ids"] for a in json.loads(text)["Event"]["Attribute"] if a["value"] == "bad.example"} - {True}, set(), name)

    def test_every_file_hash_is_for_detection(self):
        """One is a row of the case, the other is only in its list of files, and the day files mark neither."""
        rows, one, two = self.repo / "cases/one/indicators.csv", "a" * 64, "b" * 64
        rows.write_text(rows.read_text() + f"sha256,{one},file_hash,operator,role,words,,2026-01-01,,readme,\n")
        (self.repo / "cases/one/files.csv").write_text(f"sha256,kind,delivered_by,source\n{one},archive,,\n{two},installer,,\n")
        for name, items in (("stix2", "objects"), ("misp", "Attribute")):
            path = self.repo / f"feed/2026-01-01.{name}.json"
            data = json.loads(path.read_text())
            data.get("Event", data)[items].extend(
                {"type": "indicator", "id": f"indicator--{uuid.uuid5(feed.NS, v)}", "name": f"sha256 {v}", "labels": ["malicious-activity"], **STIX} if name == "stix2" else
                {"type": "sha256", "category": "Payload delivery", "value": v, "to_ids": False} for v in (one, two))
            path.write_text(json.dumps(data))
        self.commit("2026-01-02T00:00:00Z")
        files = self.files()
        for folder in ("feed/misp/", "feed/all/misp/"):
            events = [json.loads(v)["Event"] for k, v in files.items() if k.startswith(folder) and '"Event"' in v]
            self.assertEqual({a["value"]: a["to_ids"] for x in events for a in x["Attribute"] if a["type"] == "sha256"}, {one: True, two: True})
        for name in ("bundle", "all"):
            labels = {o.get("name"): o.get("labels") for o in json.loads(files[f"feed/stix/{name}.json"])["objects"]}
            self.assertEqual([labels[f"sha256 {v}"] for v in (one, two)], [["malicious-activity"]] * 2)
        self.assertEqual({r["warning"] for r in csv.DictReader(io.StringIO(files["feed/all.csv"])) if r["type"] == "sha256"}, {""})

    def test_bad_input_stops_the_build(self):
        for rows in ([], [("url", "a\u202eb", "", True, [])], [("domain", "github.com", "", True, [])], [("domain", "vercel.app", "", True, [])], [("ip", "224.0.0.1", "", True, [])], [("domain", "x y#z", "", True, [])],
                     [("ip", "0.0.0.0/0", "", True, [])]):
            with self.subTest(rows):
                self.write(rows)
                self.assertRaises(ValueError, self.files)

    def test_a_link_that_holds_an_address_leaves_its_row_out(self):
        """Somebody else can choose the link. The address must not go out, and the feeds must not stop."""
        page = "https://pages.example/x/y"
        self.add_to_day_files(("url", page))
        self.row("url", page, evidence="lure_page_host", words="Lure for the page in linked_to")
        self.commit("2026-01-02T00:00:00Z")
        before, path = self.files(), self.repo / "cases/one/indicators.csv"
        good = path.read_text()
        for link in ("https://x.example/a@b.example", "https://x.example/?u=https://a@b.example", "https://a@b.example@x.example/", "https://somebody@gmail.com/",
                     "https://somebody@yahoo.co.uk:8080/x", "https://a%40b.example@x.example/", "https://a@b%2Eexample@x.example/", "https://a\uff20b.example@x.example/",
                     "https://somebody@gmail.com./", "https://somebody@gmail.com.:443", "https://somebody@users.noreply.github.com/", "https://somebody@t-online.de",
                     "https://x.example/?e=a%40b.example", "https://a%2540b.example@x.example/", "https://somebody%40gmail.com/", "https://somebody@gmail%2Ecom/"):
            with self.subTest(link):
                path.write_text(good)
                self.row("url", link, evidence="lure_page_host")
                with contextlib.redirect_stdout(io.StringIO()) as said:
                    files = self.files()
                self.assertEqual({k for k in files if files[k] != before[k]}, set())
                self.assertNotIn(link, said.getvalue())
                self.assertIn("::warning::1 links with an e-mail address in them", said.getvalue())
        path.write_text(good)
        for link in ("https://brand.example@evil.example/x", "https://evil.example/@me.com", "https://x@gmail.com.evil.example/", "https://x@mygmail.com/"):
            self.assertFalse(feed.holds_mail(link), link)

    def test_an_empty_part_between_two_links_stops_nothing(self):
        self.row("url", "https://pages.example/x/y", evidence="lure_page_host", link="bad.example | ")
        self.add_to_day_files(("url", "https://pages.example/x/y"))
        links = {r["value"]: r["linked_to"] for r in csv.DictReader(io.StringIO(self.files()["feed/indicators.csv"]))}
        self.assertEqual(links["https://pages.example/x/y"], "bad.example")

    def test_the_search_for_an_address_is_fast_on_a_long_text(self):
        start = time.monotonic()
        self.assertFalse(feed.holds_mail("a" * 100_000))
        self.assertLess(time.monotonic() - start, 5)

    def test_a_link_with_a_brand_before_its_host_stops_nothing(self):
        """The brand and the host look like an e-mail address together. The link goes out as the case has it, also where another row points to it."""
        lure, page = "https://brand.example@evil.example/x", "https://pages.example/x/y"
        self.add_to_day_files(("url", lure), ("url", page))
        self.row("url", lure, evidence="lure_page_host")
        self.row("url", page, evidence="lure_page_host", link=f"bad.example | {lure}", words="Lure for the page in linked_to")
        self.commit("2026-01-02T00:00:00Z")
        files = self.files()
        for name in ("feed/indicators.csv", "feed/all.csv", "feed/by-type/pages.csv"):
            links = {r["value"]: r["linked_to"] for r in csv.DictReader(io.StringIO(files[name]))}
            self.assertEqual((links[lure], links[page]), ("", f"bad.example | {lure}"), name)
        links = {r["value"]: r["linked_to"] for r in json.loads(files["feed/all.json"])["indicators"]}
        self.assertEqual((links[lure], links[page]), ([], ["bad.example", lure]))
        for name in ("bundle", "all"):
            objects = {o.get("name"): o for o in json.loads(files[f"feed/stix/{name}.json"])["objects"]}
            self.assertIn(f"url {lure}", objects)
            self.assertIn(f"bad.example and {lure}", objects[f"url {page}"]["description"])
        self.assertEqual([a["value"] for x in self.all_events(files).values() for a in x["Attribute"] if a["value"] == lure], [lure])
        for text in (f"See {lure}", f"[url:value = '{lure}']"):
            self.assertEqual(feed.safe(text), text)
        for text in ("https://a@b.example@evil.example/x", "https://evil.example/?u=https://a@b.example", f"{lure} by a@b.example"):
            self.assertRaises(ValueError, feed.safe, text)
        path = self.repo / "cases/one/indicators.csv"    # the text of a row is no link
        path.write_text(path.read_text().replace(",words,", f",{lure},", 1))
        self.assertRaises(ValueError, self.files)

    def test_a_cell_that_a_spreadsheet_could_run_stops_nothing(self):
        """A stranger can choose it, such as the e-mail address of a commit. Such a value leaves its row out, and another cell only itself."""
        path, clean = self.repo / "cases/one/indicators.csv", self.files()
        good = path.read_text()
        odd = ["=x@example.org", "+x@example.org", "-x@example.org", " =x@example.org", "\uff1dx@example.org"]
        self.add_to_day_files(*(("email-src", value) for value in odd))
        for kind, value in [("email", value) for value in odd] + [("url", "@1"), ("domain", "=1+1")]:
            with self.subTest(value), contextlib.redirect_stdout(io.StringIO()) as said:
                path.write_text(good + f"{kind},{value},{EVIDENCE[kind]},operator,role,words,https://github.com/a/<b>,2026-01-01,,readme,\n")
                self.assertEqual(self.files(), clean)
                self.assertIn("::warning::1 rows that could run in a spreadsheet: left out of every file\n", said.getvalue())
        for cell in ("role", "words", "readme", "operator"):
            with self.subTest(cell), contextlib.redirect_stdout(io.StringIO()) as said:
                path.write_text(HEAD + good.removeprefix(HEAD).replace(f",{cell},", ",=1+1,", 1))
                for name in ("feed/indicators.csv", "feed/all.csv", "feed/all.json"):
                    rows = json.loads(self.files()[name])["indicators"] if name.endswith(".json") else self.table(name)
                    self.assertEqual(len(rows), len(ROWS))
                    self.assertNotIn("=1+1", [text for row in rows for text in row.values()])
                self.assertIn("1 cells that could run in a spreadsheet: left out of every file\n", said.getvalue())
        path.write_text(good.replace(",words,,", ",words,https://github.com/a/<b> | =1+1,", 1))
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual([r["linked_to"] for r in self.table("feed/indicators.csv")][0], "https://github.com/a/<b>")
        self.add_to_day_files(("package", "@some/tool"), ("other", "@some/tool"))    # the value of a package may start like that, a cell of links may not
        both = "https://github.com/a/<b> | @some/tool"
        for links, wanted, said_so in ((both, both, ""), ("@some/tool | https://github.com/a/<b>", both, ""),
                                       ("@some/tool", "", "::warning::1 links that could run in a spreadsheet: left out of every file\n")):
            path.write_text(good.replace(",words,,", f",words,{links},", 1) + "package,@some/tool,malicious_package,operator,role,words,,2026-01-01,,readme,\n")
            for name in ("feed/indicators.csv", "feed/all.csv"):
                with self.subTest((links, name)), contextlib.redirect_stdout(io.StringIO()) as said:
                    rows = self.table(name)
                    self.assertEqual([r["linked_to"] for r in rows if r["type"] == "domain"], [wanted])
                    self.assertIn("@some/tool", [r["value"] for r in rows])
                    self.assertEqual(said.getvalue(), said_so)

    def test_such_an_address_in_an_old_commit_changes_no_time(self):
        self.add_to_day_files(("email-src", "=x@example.org"), ("email", "=x@example.org"))
        path, before = self.repo / "cases/one/indicators.csv", self.files()
        good = path.read_text()
        path.write_text(good + "email,=x@example.org,lure_commit_author,operator,role,words,,2026-01-01,,readme,\n")
        self.commit("2099-01-01T00:00:00Z")
        path.write_text(good)
        self.commit("2099-01-02T00:00:00Z")
        self.assertEqual(before, self.files() | {"indicators.html": before["indicators.html"]})

    # --- the feeds of all indicators

    def table(self, name):
        return list(csv.DictReader(io.StringIO(self.files()[name])))

    def all_events(self, files=None):
        return {k: json.loads(v)["Event"] for k, v in (files or self.files()).items() if k.startswith("feed/all/misp/") and '"Event"' in v}

    def second_case(self, rows):
        (self.repo / "cases/two").mkdir(exist_ok=True)
        (self.repo / "cases/two/index.md").write_text("# Case two\n")
        (self.repo / "cases/two/indicators.csv").write_text(HEAD + rows)

    def test_full_list_holds_each_indicator_once_and_the_parts_add_up(self):
        self.second_case("domain,bad.example,loader_script_host,kit,second role,words,,2025-12-01,,readme,\n"
                         "url,https://pages.example/x/y,dead_drop,operator,role,words,,2026-01-01,,readme,\n")
        for name in ("stix2", "misp"):
            path = self.repo / f"feed/2026-01-01.{name}.json"
            data = json.loads(path.read_text())
            (data["objects"] if name == "stix2" else data["Event"]["Attribute"]).append(
                {"id": f"indicator--{uuid.UUID(int=9)}", "name": "url https://pages.example/x/y", "labels": ["x"], **STIX} if name == "stix2" else
                {"type": "url", "category": "Network activity", "value": "https://pages.example/x/y", "to_ids": False})
            path.write_text(json.dumps(data))
        self.commit("2026-01-02T00:00:00Z")
        files, rows = self.files(), self.table("feed/all.csv")
        keys = [(r["type"], r["value"]) for r in rows]
        self.assertEqual((keys, len(keys)), (sorted(set(keys)), len(ROWS) + 1))
        bad = next(r for r in rows if r["value"] == "bad.example")
        self.assertEqual((bad["cases"], bad["role"], bad["recorded"]), ("one; two", "role; second role", "2025-12-01"))
        parts = {k: list(csv.DictReader(io.StringIO(v))) for k, v in files.items() if k.startswith("feed/by-type/")}
        self.assertEqual(set(parts), {f"feed/by-type/{name}.csv" for name in master.GROUPS})
        joined = [{k: v for k, v in r.items() if k not in master.OWNER} for part in parts.values() for r in part]
        self.assertEqual(sorted(joined, key=lambda r: (r["type"], r["value"])), rows)
        self.assertEqual([r["value"] for r in parts["feed/by-type/pages.csv"]], ["https://pages.example/x/y"])
        self.assertEqual([r["value"] for r in parts["feed/by-type/repositories.csv"]], ["https://github.com/a/<b>"])

    def link(self, evidence, link, address="someone@example.org"):
        path = self.repo / "cases/one/indicators.csv"
        self.write([r for r in ROWS if r[0] != "email"])
        path.write_text(path.read_text() + f"email,{address},{evidence},operator,role,words,{link},2026-01-01,,readme,\n")

    def test_owner_email_comes_only_from_a_link_of_the_right_kind(self):
        name, link = "feed/by-type/repositories.csv", "https://github.com/a/<b>"
        for evidence, linked, basis in (("lure_commit_author", "", ""), ("e", link, ""), ("lure_commit_author_name", link, ""),
                                        ("lure_commit_author", "https://github.com/a", ""),
                                        ("lure_commit_author", link, "commit author, linked by GitHub to the account"),
                                        ("lure_repo_owner", link, "address on the account's commits, linked by GitHub"),
                                        ("lure_commit_author; lure_repo_owner", link, "address on the account's commits, linked by GitHub"),
                                        ("lure_commit_author;lure_repo_owner", link, "address on the account's commits, linked by GitHub")):
            with self.subTest((evidence, linked)):
                self.link(evidence, linked)
                row, = self.table(name)
                self.assertEqual([row[k] for k in master.OWNER],
                                 ["someone@example.org", basis, "probably a throwaway account"] if basis else ["", "", ""])

    def test_two_owner_addresses_keep_their_own_basis(self):
        link = "https://github.com/a/<b>"
        self.link("lure_repo_owner", link)
        path = self.repo / "cases/one/indicators.csv"
        path.write_text(path.read_text() + f"email,another@example.org,lure_commit_author,operator,role,words,{link},2026-01-01,,readme,\n")
        data = json.loads((self.repo / "feed/2026-01-01.misp.json").read_text())
        data["Event"]["Attribute"].append({"type": "email-src", "category": "Network activity", "value": "another@example.org", "to_ids": False})
        (self.repo / "feed/2026-01-01.misp.json").write_text(json.dumps(data))
        path = self.repo / "feed/2026-01-01.stix2.json"
        data = json.loads(path.read_text())
        data["objects"].append({**data["objects"][2], "name": "email another@example.org"})
        path.write_text(json.dumps(data))
        row, = self.table("feed/by-type/repositories.csv")
        self.assertEqual(row["owner_email"], "another@example.org | someone@example.org")
        self.assertEqual(row["owner_email_basis"], " | ".join(master.BASIS.values()))

    def test_address_of_several_repositories(self):
        one, two = "https://github.com/a/<b>", "https://github.com/a/two"
        for name, items in (("stix2", "objects"), ("misp", "Attribute")):
            path = self.repo / f"feed/2026-01-01.{name}.json"
            data = json.loads(path.read_text())
            part = data.get("Event", data)[items]
            part.append({**part[3], **({"name": f"url {two}", "id": f"indicator--{uuid.uuid5(feed.NS, 'two')}"} if name == "stix2" else {"value": two})})
            path.write_text(json.dumps(data))
        self.link("lure_repo_owner", f"{one} | {two}")
        path = self.repo / "cases/one/indicators.csv"
        path.write_text(path.read_text() + f"url,{two},lure_repo,operator,role,words,,2026-01-01,,readme,\n")
        # A second case knows the same address as the commit author of one of the two.
        self.second_case(f"email,someone@example.org,lure_commit_author,operator,role,words,{two},2026-01-01,,readme,\n")
        self.commit("2026-01-02T00:00:00Z")
        rows = {r["value"]: (r["owner_email"], r["owner_email_basis"]) for r in self.table("feed/by-type/repositories.csv")}
        self.assertEqual(rows, {one: ("someone@example.org", master.BASIS["lure_repo_owner"]),
                                two: ("someone@example.org", master.BASIS["lure_commit_author"])})
        row, = self.table("feed/by-type/email-addresses.csv")
        self.assertEqual(row["linked_to"], f"{one} | {two}")

    def test_withdrawn_repository_leaves_every_file_while_its_address_stays(self):
        link = "https://github.com/a/<b>"
        self.link("lure_commit_author", link)
        self.commit("2099-01-01T00:00:00Z")
        self.assertIn(link, self.files()["feed/indicators.csv"])
        path = self.repo / "cases/one/indicators.csv"
        path.write_text("".join(x for x in path.read_text().splitlines(True) if not x.startswith("url,")))
        self.commit("2099-01-02T00:00:00Z")
        with contextlib.redirect_stdout(io.StringIO()) as said:
            files = self.files()
        self.assertEqual(said.getvalue(), "1 links to something that no case lists were left out\n")
        for name, text in files.items():
            self.assertNotIn("github.com/a/", text, name)
        self.assertIn("someone@example.org", files["feed/all.csv"])

    def test_link_that_is_not_exactly_a_listed_repository_is_left_out(self):
        good = "https://github.com/a/<b>"
        for link in (good + "/", "https://GitHub.com/a/<b>", "github.com/a/<b>", f"{good}; {good}"):
            with self.subTest(link), contextlib.redirect_stdout(io.StringIO()):
                self.link("lure_commit_author", link)
                row, = self.table("feed/by-type/repositories.csv")
                self.assertEqual([row[k] for k in master.OWNER], ["", "", ""])

    def test_warning_column(self):
        files = self.files()
        self.assertEqual({r["type"]: r["warning"] for r in self.table("feed/all.csv")},
                         {"domain": "", "ip": "not for detection", "url": "", "email": "probably a throwaway account", "package": "",
                          "contract_address": "", "crypto_address": ""})
        self.assertEqual([r["warning"] for r in self.table("feed/by-type/ip-addresses.csv")], ["not for detection"])

    def packages(self):
        """The objects of the package in both STIX files, with their public record in the case row."""
        path = self.repo / "cases/one/indicators.csv"
        path.write_text("".join(x.replace("2026-01-01,,", "2026-01-01,public_record=MAL-2026-1; first_release=2026-01-01,") if x.startswith("package,") else x
                                for x in path.read_text().splitlines(True)))
        return [next(o for o in json.loads(self.files()[f"feed/stix/{name}.json"])["objects"] if o.get("name") == "package pypi:some-tool")
                for name in ("bundle", "all")]

    def test_package_pattern_names_the_registry_and_no_version(self):
        for item in self.packages():
            self.assertEqual(item["pattern"], "[software:name = 'some-tool' AND software:x_registry = 'pypi']")
            self.assertEqual((item["id"], item["created"], item["modified"]), (IDS[4], STIX["created"], "2026-12-23T03:00:01.000Z"))  # its record is newer than the release
            self.assertEqual(item["external_references"], [{"source_name": "OSV", "external_id": "MAL-2026-1", "url": "https://osv.dev/vulnerability/MAL-2026-1"}])

    def test_package_fields_with_a_quoted_name_and_an_odd_record(self):
        row = {"value": "npm:@a/b'c", "details": "public_record=other"}
        self.assertEqual(feed.package_fields(row), {"pattern": "[software:name = '@a/b\\'c' AND software:x_registry = 'npm']"})
        self.assertEqual(feed.package_fields({**row, "value": "no-registry"}), {})
        odd = {"value": "npm:x", "details": "public_record=MAL-\uff12\uff10\uff12\uff16-1"}
        self.assertNotIn("external_references", feed.package_fields(odd))

    @unittest.skipUnless(importlib.util.find_spec("stix2"), "needs stix2")
    def test_package_pattern_loads_with_the_stix2_library(self):
        import stix2
        for item in self.packages():
            self.assertEqual(stix2.parse(item).pattern, "[software:name = 'some-tool' AND software:x_registry = 'pypi']")

    def test_the_json_note_names_only_warnings_that_the_field_holds(self):
        files = self.files()
        self.assertEqual(json.loads(files["feed/all.json"])["note"], master.NOTE)
        warnings = {r["type"]: r["warning"] for r in csv.DictReader(io.StringIO(files["feed/all.csv"]))}
        self.assertEqual((warnings["email"], warnings["ip"]), ("probably a throwaway account", "not for detection"))
        self.assertEqual(warnings["url"], "")    # so the note may not say that the field marks repositories

    def test_network_and_account_rows_are_context(self):
        rows = self.repo / "cases/one/indicators.csv"
        rows.write_text(rows.read_text() + "asn,AS64500,e,operator,role,words,,2026-01-01,,readme,\npublisher_account,somebody,e,operator,role,words,,2026-01-01,,readme,\n")
        path = self.repo / "feed/2026-01-01.misp.json"
        data = json.loads(path.read_text())
        data["Event"]["Attribute"] += [{"type": t, "category": "Network activity", "value": v, "to_ids": False}
                                       for t, v in (("AS", "AS64500"), ("github-username", "somebody"))]
        path.write_text(json.dumps(data))
        self.commit("2026-01-02T00:00:00Z")
        files = self.files()
        for folder in ("feed/misp/", "feed/all/misp/"):
            found = {a["value"]: (a["type"], a["category"], a["to_ids"]) for k, v in files.items() if k.startswith(folder) and '"Event"' in v
                     for a in json.loads(v)["Event"]["Attribute"]}
            self.assertEqual((found["AS64500"], found["somebody"]), (("AS", "Network activity", False), ("other", "Other", False)))
        for value, name in (("AS64500", "autonomous-systems"), ("somebody", "publisher-accounts")):
            for path in ("feed/indicators.csv", "feed/all.csv", f"feed/by-type/{name}.csv"):
                self.assertEqual([r["warning"] for r in csv.DictReader(io.StringIO(files[path])) if r["value"] == value], ["not for detection"])
            self.assertNotIn(value, files["feed/stix/bundle.json"] + files["feed/stix/all.json"] + files["feed/hosts.txt"])

    def test_unknown_type_is_left_out_and_withdrawals_still_go_out(self):
        self.write([*ROWS[1:], ("strange", "odd-value", "", True, [])])
        self.commit("2099-01-01T00:00:00Z")
        with contextlib.redirect_stdout(io.StringIO()) as said:
            files = self.files()
        self.assertEqual(said.getvalue(), "unknown indicator type strange on 1 rows: left out of every file\n")
        for name, text in files.items():
            self.assertNotIn("odd-value", text, name)
            self.assertNotIn("bad.example", text, name)
        for folder in ("feed/misp/", "feed/all/misp/"):  # one deletion, for the host, and none for a row that was never sent
            events = [json.loads(v)["Event"] for k, v in files.items() if k.startswith(folder) and '"Event"' in v]
            self.assertEqual(sum(a.get("deleted", False) for x in events for a in x["Attribute"]), 1)

    def test_warning_column_by_case(self):
        """It comes last, and each row has its own: a host can be for detection in one case and context in another."""
        self.second_case("domain,bad.example,same_page_host,operator,role,words,,2026-01-01,,readme,\n")
        self.commit("2026-01-02T00:00:00Z")
        text = self.files()["feed/indicators.csv"]
        self.assertEqual(text.split("\n", 1)[0], "type,value,role,case,scopes,evidence_types,recorded,linked_to,source,details,description,warning")
        self.assertEqual({(r["case"], r["type"]): r["warning"] for r in csv.DictReader(io.StringIO(text))},
                         {("one", "domain"): "", ("one", "ip"): "not for detection", ("one", "email"): "probably a throwaway account", ("one", "url"): "",
                          ("one", "package"): "", ("one", "contract_address"): "", ("one", "crypto_address"): "", ("two", "domain"): "not for detection"})

    def test_full_stix_has_no_pattern_for_addresses_and_unmarked_hosts(self):
        objects = json.loads(self.files()["feed/stix/all.json"])["objects"]
        labels = {o["name"]: o["labels"] for o in objects if o["type"] == "indicator"}
        self.assertEqual(labels, {f"{t} {v}": label for t, v, _, _, label in ROWS if "malicious-activity" in label})
        by_id = {o["id"]: o for o in objects}
        notes = {o["abstract"]: [by_id[i] for i in o["object_refs"]] for o in objects if o["type"] == "note"}
        mail, = notes["These e-mail addresses are probably throwaway accounts"]
        host, = notes["These hosts are not for detection"]
        marking, = mail.pop("object_marking_refs")
        self.assertIn("probably a throwaway account", by_id[marking]["definition"]["statement"])
        # The ids that the stix2 library gives these values.
        self.assertEqual(mail, {"type": "email-addr", "spec_version": "2.1", "id": "email-addr--6c8da77d-e9c8-545c-b65d-09358a426582",
                                "value": "someone@example.org"})
        self.assertEqual(host, {"type": "ipv4-addr", "spec_version": "2.1", "id": "ipv4-addr--089ee94a-5879-5641-a5c8-96f23028d408", "value": "8.8.4.4"})

    def test_context_host_is_an_observable_until_a_case_marks_it(self):
        rows = self.repo / "cases/one/indicators.csv"
        rows.write_text(rows.read_text().replace("bad.example,stealer_c2,", "bad.example,same_page_host,"))
        text = self.files()["feed/stix/all.json"]
        self.assertNotIn("domain bad.example", text)
        self.assertEqual([o["value"] for o in json.loads(text)["objects"] if o["type"] == "domain-name"], ["bad.example"])
        self.second_case("domain,bad.example,stealer_c2,operator,role,words,,2026-01-01,,readme,\n")
        self.commit("2026-01-02T00:00:00Z")
        files = self.files()
        objects = json.loads(files["feed/stix/all.json"])["objects"]
        self.assertEqual(next(o for o in objects if o.get("name") == "domain bad.example")["labels"], ["malicious-activity"])
        self.assertFalse([o for o in objects if o["type"] == "domain-name"])
        marks = {a["value"]: a["to_ids"] for x in self.all_events(files).values() for a in x["Attribute"]}
        self.assertEqual((marks["bad.example"], files["feed/hosts.txt"]), (True, "bad.example\n"))

    def test_full_misp_has_an_event_per_type_and_ids_of_its_own(self):
        files = self.files()
        events = self.all_events(files)
        manifest = json.loads(files["feed/all/misp/manifest.json"])
        self.assertEqual({f"feed/all/misp/{k}.json" for k in manifest}, set(events))
        self.assertEqual({x["info"].split(": ")[1] for x in events.values()}, {"Repositories", "Domains", "IP addresses", "E-mail addresses", "Packages",
                                                                             "Smart contracts", "Wallets"})
        marks = {a["value"]: a["to_ids"] for x in events.values() for a in x["Attribute"]}
        self.assertEqual(marks, {v: ids for _, v, _, ids, _ in ROWS})
        old = [json.loads(v)["Event"] for k, v in files.items() if k.startswith("feed/misp/") and '"Event"' in v]
        ids = [{i for x in xs for i in [x["uuid"], *(a["uuid"] for a in x["Attribute"])]} for xs in (old, events.values())]
        self.assertFalse(ids[0] & ids[1])
        self.assertEqual(events, self.all_events())

    def test_full_misp_deletes_only_what_no_case_lists(self):
        def domains():
            event, = (x for x in self.all_events().values() if x["info"].endswith("Domains"))
            attribute, = event["Attribute"]
            return attribute, int(event["timestamp"])
        self.second_case("domain,bad.example,stealer_c2,operator,role,words,,2026-01-01,,readme,\n")
        self.commit("2099-01-01T00:00:00Z")
        before, first = domains()
        self.write(ROWS[1:])
        self.commit("2099-01-02T00:00:00Z")
        still, second = domains()
        self.assertEqual((still["uuid"], still["value"], still["deleted"]), (before["uuid"], "bad.example", False))
        self.second_case("")
        self.commit("2099-01-03T00:00:00Z")
        gone, third = domains()
        self.assertEqual((gone["uuid"], gone["value"], gone["deleted"], gone["to_ids"]), (before["uuid"], "deleted", True, False))
        self.assertTrue(first < second < third)
        self.assertNotIn("bad.example", "".join(v for k, v in self.files().items() if "all" in k or "by-type" in k))
        self.write(ROWS)
        self.commit("2099-01-04T00:00:00Z")
        self.assertIs(domains()[0]["deleted"], False)

    @unittest.skipUnless(importlib.util.find_spec("stix2"), "needs stix2")
    def test_full_stix_loads_with_the_stix2_library(self):
        import stix2
        rows = self.repo / "cases/one/indicators.csv"
        for change in ("bad.example,stealer_c2,", "bad.example,same_page_host,"):
            rows.write_text(rows.read_text().replace("bad.example,stealer_c2,", change))
            bundle = stix2.parse(self.files()["feed/stix/all.json"])
            hosts = ["ipv4-addr"] if change.endswith(",stealer_c2,") else ["domain-name", "ipv4-addr"]
            self.assertEqual(sorted(o.type for o in bundle.objects if not o.get("revoked")),
                             sorted(["email-addr", "marking-definition", "note", "note", *hosts, *["indicator"] * (6 - len(hosts))]))
            for o in bundle.objects:
                if "value" in o:
                    self.assertEqual(type(o)(value=o.value).id, o.id)

    @unittest.skipUnless(importlib.util.find_spec("pymisp"), "needs pymisp")
    def test_full_misp_loads_with_the_pymisp_library(self):
        import pymisp
        self.write(ROWS[1:])
        self.commit("2099-01-01T00:00:00Z")
        found = {}
        for data in self.all_events().values():
            event = pymisp.MISPEvent()
            event.from_dict(**data)
            found.update({a.value: bool(a.deleted) for a in event.attributes})
        self.assertEqual(found, {"deleted": True, **{v: False for _, v, *_ in ROWS[1:]}})

    def test_checks_cover_the_finished_cells(self):
        for text in ("=1+1", " +1", "a\u202eb", "a\nb", "by someone@example.org"):
            with self.subTest(text):
                self.assertRaises(ValueError, master.safe, text)
        for text, more in (("someone@example.org", {"address": True}), ("@scope/name", {"package": True}), ("axios@1.14.1", {})):
            self.assertEqual(master.safe(text, **more), text)

    # --- the time of each row, and what was withdrawn

    def add_to_day_files(self, *pairs):
        for name, items in (("stix2", "objects"), ("misp", "Attribute")):
            path = self.repo / f"feed/2026-01-01.{name}.json"
            data = json.loads(path.read_text())
            data.get("Event", data)[items].extend(
                {"type": "indicator", "id": f"indicator--{uuid.uuid5(feed.NS, v)}", "name": f"{t} {v}", "labels": ["malicious-activity"], **STIX}
                if name == "stix2" else {"type": t, "category": "Network activity", "value": v, "to_ids": True} for t, v in pairs)
            path.write_text(json.dumps(data))

    def row(self, *cells, link="", words="words", details="", evidence="stealer_c2"):
        path = self.repo / "cases/one/indicators.csv"
        path.write_text(path.read_text() + f"{cells[0]},{cells[1]},{evidence},operator,role,{words},{link},2026-01-01,{details},readme,\n")

    @staticmethod
    def times(files):
        """Every object in the MISP and STIX files by its id, with its time."""
        found = {}
        for name, text in files.items():
            if '"Event"' in text:
                event = json.loads(text)["Event"]
                found[event["uuid"]] = int(event["timestamp"])
                found |= {a["uuid"]: int(a["timestamp"]) for a in event["Attribute"]}
            elif name.startswith("feed/stix/"):
                found |= {(name, o["id"]): o["modified"] for o in json.loads(text)["objects"] if "modified" in o}
        return found

    def newer(self, before, after):
        """The values and names of what got a new time. No time may go down."""
        old, new = self.times(before), self.times(after)
        self.assertFalse([k for k in old.keys() - new.keys() if not k[1].startswith("note--")])  # a note without hosts is not sent
        self.assertFalse([k for k in old.keys() & new.keys() if new[k] < old[k]])
        names = {}
        for name, text in after.items():
            if '"Event"' in text:
                event = json.loads(text)["Event"]
                names[event["uuid"]] = event["info"]
                names |= {a["uuid"]: a["value"] for a in event["Attribute"]}
                self.assertEqual(int(event["timestamp"]), max(int(a["timestamp"]) for a in event["Attribute"]))
            elif name.startswith("feed/stix/"):
                names |= {(name, o["id"]): o.get("name", o.get("abstract")) for o in json.loads(text)["objects"]}
        return sorted(names[k] for k in new if new[k] != old.get(k))

    def test_a_new_row_gives_a_new_time_to_itself_only(self):
        before = self.files()
        self.assertEqual({t for t in self.times(before).values() if isinstance(t, int)}, {feed.unix(feed.RELEASES[-1][0])})
        self.add_to_day_files(("domain", "new.example"))
        self.row("domain", "new.example")
        self.commit("2099-01-01T00:00:00Z")
        after = self.files()
        self.assertEqual(self.newer(before, after), sorted(["Case one", "Groundwork: Case one", "Groundwork, all cases: Domains", "new.example", "new.example",
                                                            "domain new.example", "domain new.example"]))
        self.assertEqual(after, self.files())  # built twice, the same bytes

    def test_a_status_gives_no_new_time(self):
        before = self.files()
        path = self.repo / "cases/one/indicators.csv"
        path.write_text(path.read_text().replace(",2026-01-01,,", ",2026-01-01,status=not_found; status_since=2099-01-01,"))
        self.commit("2099-01-01T00:00:00Z")
        after = self.files()
        self.assertNotEqual(before["feed/all.csv"], after["feed/all.csv"])
        for name in before:
            if name.endswith(".json") and name != "feed/all.json":    # it holds the status, like the CSV, and no time
                self.assertEqual(before[name], after[name], name)

    def test_a_changed_mark_comment_or_pattern_gives_a_new_time(self):
        rows = self.repo / "cases/one/indicators.csv"
        day = self.repo / "feed/2026-01-01.stix2.json"
        before = self.files()
        for n, (path, old, new, both) in enumerate(((rows, "bad.example,stealer_c2,operator,role,words", "bad.example,stealer_c2,operator,role,other words", True),
                                                    (rows, "8.8.4.4,same_page_host", "8.8.4.4,backdoor_c2", True), (day, "pattern.example", "changed.example", False))):
            path.write_text(path.read_text().replace(old, new))
            if both and "8.8" in old:
                self.day_files("8.8.4.4", True)
            self.commit(f"2099-01-0{n + 1}T00:00:00Z")
            after = self.files()
            names = self.newer(before, after)
            self.assertEqual([names.count(x) for x in ("bad.example", "8.8.4.4")], [[2, 0], [0, 2], [0, 0]][n])
            self.assertEqual("domain bad.example" in names, n != 1)
            self.assertNotIn("someone@example.org", names)
            before = after

    def test_no_time_goes_down_with_an_old_date_or_a_merge(self):
        path = self.repo / "cases/one/indicators.csv"
        clean = path.read_text()
        self.git("checkout", "-qb", "side")
        path.write_text(clean.replace("https://github.com/a/<b>,lure_repo,operator,role,words", "https://github.com/a/<b>,lure_repo,operator,role,side"))
        self.commit("2026-02-01T00:00:00Z")
        self.git("checkout", "-q", "-")
        path.write_text(clean.replace("bad.example,stealer_c2,operator,role,words", "bad.example,stealer_c2,operator,role,later"))
        self.commit("2099-01-02T00:00:00Z")
        one = self.files()
        path.write_text(path.read_text().replace("role,later", "role,again"))
        self.commit("2027-01-01T00:00:00Z")  # changed after the commit before it, and dated earlier
        two = self.files()
        self.assertEqual(self.newer(one, two).count("bad.example"), 2)
        self.git("merge", "-q", "-m", "x", "side", stdout=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin:/usr/local/bin", "GIT_COMMITTER_DATE": "2027-01-02T00:00:00Z"})
        three = self.files()
        self.assertEqual(self.newer(two, three).count("https://github.com/a/<b>"), 2)
        self.assertGreater(max(t for t in self.times(three).values() if isinstance(t, int)), max(t for t in self.times(two).values() if isinstance(t, int)))

    def test_a_commit_that_no_build_can_read_changes_nothing(self):
        """A missing column, a broken row and a missing title, each corrected by the next commit."""
        before = self.files()
        path = self.repo / "cases/one/indicators.csv"
        good = path.read_text()
        for n, bad in enumerate((good.replace("type,value,evidence_types,scopes,role", "type,value,evidence_types,scopes,first_finder"),
                                 good.replace("type,value", "kind,value"), good + "url\n", good + "domain,only.example,stealer_c2\n")):
            path.write_text(bad)
            self.commit(f"2099-01-0{n + 1}T00:00:00Z")
            self.assertRaises(Exception, self.files)
        (self.repo / "cases/one/index.md").write_text("")
        self.commit("2099-01-05T00:00:00Z")
        path.write_text(good)
        (self.repo / "cases/one/index.md").write_text("# Case one\n")
        self.commit("2099-01-06T00:00:00Z")
        self.assertEqual(before, self.files() | {"indicators.html": before["indicators.html"]})  # the page says when the cases last changed

    def bundles(self, files=None):
        files = files or self.files()
        both = [json.loads(files[f"feed/stix/{name}.json"])["objects"] for name in ("bundle", "all")]
        gone = [[o for o in objects if o.get("revoked") and o["type"] == "indicator"] for objects in both]
        self.assertEqual(*gone)
        live = [[o["id"] for o in objects if o.get("name") == "domain bad.example"] for objects in both]
        self.assertEqual(*live)
        return live[0], gone[0]

    def test_withdrawn_returned_and_withdrawn_again_in_stix(self):
        first = [IDS[0]]
        self.assertEqual(self.bundles(), (first, []))
        self.write(ROWS[1:])
        self.commit("2099-01-01T00:00:00Z")
        files = self.files()
        live, (one,) = self.bundles(files)
        self.assertEqual((live, one), ([], {
            "type": "indicator", "spec_version": "2.1", "id": IDS[0], "created": STIX["created"], "modified": "2099-01-01T00:00:00.000Z", "revoked": True,
            "name": "Withdrawn", "pattern": "[x-groundwork:value = 'withdrawn']", "pattern_type": "stix", "valid_from": STIX["valid_from"]}))
        for name, text in files.items():
            self.assertNotIn("bad.example", text, name)
            self.assertNotIn("pattern.example", json.dumps(one))
        self.assertNotIn(IDS[0], json.loads(files["feed/stix/bundle.json"])["objects"][0]["object_refs"])
        self.write(ROWS)
        self.commit("2099-01-02T00:00:00Z")
        files = self.files()
        (second,), gone = self.bundles(files)
        self.assertNotEqual(second, IDS[0])
        self.assertEqual(gone, [one])
        self.assertIn(second, json.loads(files["feed/stix/bundle.json"])["objects"][0]["object_refs"])
        self.write(ROWS[1:])
        self.commit("2099-01-03T00:00:00Z")
        live, gone = self.bundles()
        self.assertEqual((live, gone[0], [o["id"] for o in gone]), ([], one, [IDS[0], second]))
        with mock.patch.object(feed, "RELEASES", (*feed.RELEASES, ("2128-01-01T00:00:00.000Z", self.head()))):  # a later release leaves them alone
            self.assertEqual(self.bundles()[1], gone)
        self.write(ROWS)
        self.commit("2099-01-04T00:00:00Z")
        (third,), again = self.bundles()
        self.assertEqual((again, len({IDS[0], second, third})), (gone, 3))

    def test_downgraded_or_renamed_is_revoked_too(self):
        rows, day = self.repo / "cases/one/indicators.csv", self.repo / "feed/2026-01-01.stix2.json"
        clean = rows.read_text()
        rows.write_text(clean.replace("bad.example,stealer_c2,", "bad.example,same_page_host,"))
        self.commit("2099-01-01T00:00:00Z")
        live, gone = self.bundles()
        self.assertEqual((live, [o["id"] for o in gone]), ([], [IDS[0]]))
        rows.write_text(clean)
        other = f"indicator--{uuid.uuid5(feed.NS, 'other')}"
        day.write_text(day.read_text().replace(IDS[0], other))
        self.commit("2099-01-02T00:00:00Z")
        self.assertEqual(self.bundles(), ([other], gone))

    def test_a_commit_dated_before_the_release_and_pushed_after_it_arrives(self):
        self.row("url", "https://pages.example/x/y", evidence="dead_drop")
        self.add_to_day_files(("url", "https://pages.example/x/y"))
        self.commit("2026-01-02T00:00:00Z")
        self.release("2026-12-23T03:00:00.000Z")
        before = self.files()
        path = self.repo / "cases/one/indicators.csv"
        path.write_text("".join(x.replace("role,words", "role,other") if x.startswith("url,https://pages") else x
                                for x in path.read_text().splitlines(True) if not x.startswith("domain,")))
        self.commit("2026-12-20T00:00:00Z")
        after = self.files()
        self.assertEqual(self.newer(before, after), sorted(["Case one", "Groundwork: Case one", "Groundwork, all cases: Domains", "Groundwork, all cases: Pages",
                                                            "deleted", "deleted", *["https://pages.example/x/y"] * 2, *["url https://pages.example/x/y"] * 2, *["Withdrawn"] * 2]))

    def test_a_later_release_changes_no_time_of_an_earlier_commit(self):
        """Neither that of a commit before the release, nor that of one between two releases. Only what is newer than both has a time after both."""
        first = feed.RELEASES
        self.write(ROWS[1:])
        self.commit("2026-01-02T00:00:00Z")
        gone = self.bundles()[1]
        self.assertEqual(gone[0]["modified"], "2026-12-23T03:00:01.000Z")
        self.release("2027-01-01T00:00:00.000Z", first)
        files = self.files()
        self.assertEqual(self.bundles(files)[1], gone)
        self.assertEqual({t for t in self.times(files).values() if isinstance(t, int)}, {feed.unix("2027-01-01T00:00:00.000Z")})
        self.write(ROWS[1:4] + ROWS[5:])
        self.commit("2026-01-03T00:00:00Z")
        self.assertEqual(sorted(o["modified"] for o in self.bundles()[1]), ["2026-12-23T03:00:01.000Z", "2027-01-01T00:00:01.000Z"])

    def report(self, files):
        return [o for o in json.loads(files["feed/stix/bundle.json"])["objects"] if o["type"] == "report"]

    def test_a_case_that_left_is_withdrawn_with_its_link_and_report(self):
        """Its folder is gone or only its rows are, and the case can come back."""
        self.second_case("domain,bad.example,stealer_c2,operator,role,words,,2026-01-01,,readme,\n")
        self.commit("2099-01-01T00:00:00Z")
        before = self.files()
        two, start = feed.key_of("link", "two"), self.head()
        old = next(o for o in self.report(before) if o["name"] == "Case two")
        for folder_stays in (True, False):
            with self.subTest(folder_stays):
                self.git("checkout", "-q", "-B", "work", start)
                if folder_stays:
                    self.second_case("")
                else:
                    shutil.rmtree(self.repo / "cases/two")
                self.commit("2099-01-02T00:00:00Z")
                files = self.files()
                event = json.loads(files[f"feed/misp/{feed.key_of('event', 'two')}.json"])["Event"]
                link, = (a for a in event["Attribute"] if a["uuid"] == two)
                self.assertEqual((link["deleted"], link["value"], link["timestamp"]), (True, "deleted", str(feed.unix("2099-01-02T00:00:00.000Z"))))
                self.assertEqual({a["deleted"] for a in event["Attribute"]}, {True})
                gone, = (o for o in self.report(files) if o.get("revoked"))
                self.assertEqual(gone, {"type": "report", "spec_version": "2.1", "id": old["id"], "created": old["created"], "modified": "2099-01-02T00:00:00.000Z",
                                        "revoked": True, "name": "Withdrawn", "report_types": ["indicator"], "published": old["published"], "object_refs": [IDS[0]]})
                self.assertNotIn("report", {o["type"] for o in json.loads(files["feed/stix/all.json"])["objects"]})
                self.assertNotIn("Case two", "".join(v for k, v in files.items() if k.endswith(".json")))
                self.second_case("domain,bad.example,stealer_c2,operator,role,words,,2026-01-01,,readme,\n")
                self.commit("2099-01-03T00:00:00Z")
                files = self.files()
                event = json.loads(files[f"feed/misp/{feed.key_of('event', 'two')}.json"])["Event"]
                link, = (a for a in event["Attribute"] if a["uuid"] == two)
                self.assertEqual((link["deleted"], link["timestamp"]), (False, str(feed.unix("2099-01-03T00:00:00.000Z"))))
                self.assertEqual([o for o in self.report(files) if o.get("revoked")], [gone])
                back, = (o for o in self.report(files) if o["name"] == "Case two")
                self.assertNotEqual(back["id"], old["id"])
                self.assertEqual(back["created"], old["created"])

    def test_an_event_date_changes_only_with_a_newer_time(self):
        def events():
            return {k: (x["date"], int(x["timestamp"])) for k, v in self.files().items() if '"Event"' in v for x in [json.loads(v)["Event"]]}
        before, path = events(), self.repo / "cases/one/indicators.csv"
        path.write_text(path.read_text().replace(",2026-01-01,", ",2025-06-01,"))
        self.commit("2099-01-01T00:00:00Z")
        after = events()
        self.assertFalse([k for k in before if after[k][0] != before[k][0] and after[k][1] <= before[k][1]])

    def test_old_commits_that_cannot_be_read_do_not_stop_later_builds(self):
        """A file name that is not UTF-8, and JSON that is nested too deeply."""
        before, day = self.files(), self.repo / "feed/2026-01-01.stix2.json"
        good = day.read_text()

        def odd_name():
            blob = subprocess.run(["git", "-C", str(self.repo), "rev-parse", "HEAD:cases/one/index.md"], check=True, capture_output=True).stdout.strip()
            self.git("update-index", "-z", "--index-info", input=b"100644 " + blob + b"\tcases/one/\xff.md\0")  # macOS cannot hold such a file

        def deep():
            day.write_text("[" * 200000 + "]" * 200000)
            self.git("add", "-A")
        for n, change in enumerate((odd_name, deep)):
            with self.subTest(change.__name__):
                change()
                self.git("commit", "-qm", "x", env={"GIT_COMMITTER_DATE": f"2099-01-0{n + 1}T00:00:00Z", "PATH": "/usr/bin:/bin:/usr/local/bin"})
                self.assertRaises((UnicodeDecodeError, RecursionError), self.files)  # the newest commit stops the build
                day.write_text(good)
                self.commit(f"2099-01-0{n + 1}T01:00:00Z")
                self.assertEqual(before, self.files() | {"indicators.html": before["indicators.html"]})

    def test_stix_record_starts_with_stix_start(self):
        self.write(ROWS[1:])
        self.commit("2026-02-01T00:00:00Z")
        self.release("2026-12-23T03:00:00.000Z")
        self.assertEqual(self.bundles(), ([], []))
        self.write(ROWS)
        self.commit("2026-02-02T00:00:00Z")
        self.release("2026-12-23T03:00:00.000Z")
        self.assertEqual(self.bundles(), ([IDS[0]], []))

    @unittest.skipUnless(importlib.util.find_spec("stix2"), "needs stix2")
    def test_revoked_object_loads_with_the_stix2_library(self):
        import stix2
        self.write(ROWS[1:])
        self.commit("2099-01-01T00:00:00Z")
        for name in ("bundle", "all"):
            objects = stix2.parse(self.files()[f"feed/stix/{name}.json"]).objects
            self.assertEqual([(o.type, o.name) for o in objects if o.get("revoked")], [("indicator", "Withdrawn")])
        self.write(ROWS[1:3])  # nothing malicious is left, so the report goes too
        self.commit("2099-01-02T00:00:00Z")
        objects = stix2.parse(self.files()["feed/stix/bundle.json"]).objects
        self.assertEqual({(o.type, o.name, o.revoked) for o in objects}, {("indicator", "Withdrawn", True), ("report", "Withdrawn", True)})

    def test_every_indicator_has_a_plain_sentence(self):
        page, repository, one, two = "https://pages.example/x/y", "https://github.com/a/two", "a" * 64, "b" * 64
        self.add_to_day_files(("domain", "third.example"), ("url", page), ("url", repository), ("sha256", one), ("sha256", two))
        self.row("domain", "third.example", evidence="third_party_c2", words="Reported in a third-party publication; not verified here")
        self.row("url", page, evidence="dead_drop", link="bad.example", words="Public page holding an encrypted pointer to the command-and-control host in linked_to")
        self.row("url", repository, evidence="lure_repo", link="bad.example | third.example", words="Lure for the delivery host in linked_to")
        (self.repo / "cases/one/files.csv").write_text(f"sha256,kind,delivered_by,source\n{one},loader script,bad.example,sandbox run\n{two},,,\n")
        wanted = {page: "Public page holding an encrypted pointer to the command-and-control host bad.example.",
                  repository: "Lure for the delivery host bad.example and third.example.", one: "File (loader script) served by bad.example.",
                  two: "File named in the case.", "third.example": "Command-and-control host reported in a third-party publication; not verified here."}
        self.commit("2026-01-02T00:00:00Z")
        files = self.files()
        for folder, end in (("feed/misp/", ""), ("feed/all/misp/", " Cases: one.")):
            found = {a["value"]: a["comment"] for k, v in files.items() if k.startswith(folder) and '"Event"' in v for a in json.loads(v)["Event"]["Attribute"]}
            self.assertEqual({v: found[v] for v in wanted}, {v: text + end for v, text in wanted.items()})
            self.assertFalse([c for c in found.values() if not c or feed.MAIL.search(c)])
        for name in ("bundle", "all"):
            found = {o["name"].split(" ", 1)[1]: o["description"] for o in json.loads(files[f"feed/stix/{name}.json"])["objects"] if o["type"] == "indicator"}
            self.assertEqual({v: found[v] for v in wanted}, {v: f"{text} Cases: one." for v, text in wanted.items()})
            self.assertFalse([c for c in found.values() if not c or feed.MAIL.search(c)])
        for name, text in files.items():
            if name.endswith(".json") and name != "feed/all.json":    # that one has a field of this name
                self.assertNotIn("linked_to", text, name)

    def test_sentences_of_odd_rows(self):
        for cells, wanted in ((("domain", "", "", ""), "Domain named in the case."), (("domain", "role", "", ""), "Role."),
                              (("url", "", "Lure for the delivery host in linked_to", ""), "Lure for a delivery host."),
                              (("url", "", "Found beside linked_to.", ""), "Found beside another indicator."),
                              (("domain", "", "One thing | Another; its role is inferred", ""), "One thing. Another; its role is inferred."),
                              (("package", "", "Package in a public package registry that was found to be malicious by reading its code", ""),
                               "Malicious package in a public package registry."),
                              (("domain", "", "Seen once; not verified here", ""), "Seen once; not verified here."),
                              (("sha256", "", "File named in the case", ""), "File named in the case."),
                              (("sha256", "installer", "Signed with a stolen certificate", "a.example"),
                               "File (installer) served by a.example. Signed with a stolen certificate."),
                              (("sha256", "macOS binary", "", "a.example | b.example | c.example"), "File (macOS binary) served by a.example, b.example and c.example.")):
            self.assertEqual(feed.sentence(*cells), wanted)

    def test_an_address_in_a_finished_comment_stops_the_build(self):
        for comment, stops in (("By someone.", False), ("By someone@example.org.", True)):
            event = ("key", "info", "2026-01-01", [{"type": "domain", "value": "bad.example", "deleted": False, "timestamp": "1", "comment": comment}])
            with self.assertRaises(ValueError) if stops else contextlib.nullcontext():
                feed.misp_files([event])

    def test_withdrawn_host_leaves_the_rows_that_point_to_it(self):
        page = "https://pages.example/x/y"
        self.add_to_day_files(("url", page))
        self.row("url", page, evidence="dead_drop", link="bad.example", words="Pointer to the command-and-control host in linked_to")
        self.commit("2026-01-02T00:00:00Z")
        before = self.files()
        self.assertIn(page, before["feed/all.csv"])
        path = self.repo / "cases/one/indicators.csv"
        path.write_text("".join(x for x in path.read_text().splitlines(True) if not x.startswith("domain,")))
        self.commit("2099-01-02T00:00:00Z")
        with contextlib.redirect_stdout(io.StringIO()) as said:
            files = self.files()
        self.assertEqual(said.getvalue(), "1 links to something that no case lists were left out\n")
        for name, text in files.items():
            self.assertNotIn("bad.example", text, name)
        for name in ("feed/indicators.csv", "feed/all.csv", "feed/by-type/pages.csv"):
            self.assertEqual([r["linked_to"] for r in csv.DictReader(io.StringIO(files[name])) if r["value"] == page], [""])
        self.assertEqual(self.newer(before, files).count(page), 2)  # its comment named the host

    # --- the build log

    def built(self, repo):
        """What build.py prints and returns for a case repository."""
        render = build.render
        with tempfile.TemporaryDirectory() as out, contextlib.redirect_stdout(io.StringIO()) as said, contextlib.redirect_stderr(said), \
                mock.patch.object(check, "findings", return_value=check.Found([], {}, {}, 0)), \
                mock.patch.object(build, "render", lambda root, cases, *_: render(root, cases, BAD.rules, BAD.entries)), \
                mock.patch.object(sys, "argv", ["build.py", "--cases", str(repo), "--out", f"{out}/site"]):
            code = build.main()
            return code, said.getvalue(), pathlib.Path(out, "site").exists()

    def test_an_error_leaves_no_cell_text_in_the_log(self):
        self.assertEqual(self.built(self.repo)[::2], (0, True))
        self.write([("ip", "secret-cell", "", True, [])])  # ipaddress puts the cell into its error
        code, said, written = self.built(self.repo)
        self.assertRegex(said, r"\AThe website was not built\. An error stopped it: ValueError at feed\.py line \d+\.\n\Z")
        self.assertEqual((code, written), (1, False))

    def test_a_shallow_clone_stops_the_build(self):
        self.row("domain", "bad.example")
        self.commit("2026-01-02T00:00:00Z")
        with tempfile.TemporaryDirectory() as folder:
            subprocess.run(["git", "clone", "-q", "--depth", "1", f"file://{self.repo}", f"{folder}/clone"], check=True)
            clone = pathlib.Path(folder, "clone")
            self.assertRaises(history.WrongHistory, build.render, ROOT, clone, BAD.rules, BAD.entries)
            code, said, written = self.built(clone)
        self.assertIn("The clone of the case repository is shallow", said)
        self.assertEqual((code, written, said.count("\n")), (1, False, 1))

    def test_a_release_that_is_not_in_the_history_stops_the_build(self):
        with mock.patch.object(feed, "RELEASES", (*feed.RELEASES, ("2026-12-24T00:00:00.000Z", "0" * 40))):
            self.assertEqual(self.built(self.repo), (1, "The website was not built. A release in feed.py names a commit that is not in the history "
                                                        "of the case repository.\n", False))

    def test_what_git_says_stays_out_of_the_log(self):
        """The processes that git starts write to the file descriptor, so this looks there."""
        with tempfile.TemporaryFile() as log, mock.patch.dict(os.environ, GIT_TRACE="1"):
            old = os.dup(2)
            os.dup2(log.fileno(), 2)
            try:
                self.files()
            finally:
                os.dup2(old, 2)
                os.close(old)
            log.seek(0)
            self.assertEqual(log.read(), b"")

    def test_format_time_needs_the_whole_live_feeds_and_a_time_between_them_and_now(self):
        def answer(release="2026-12-23T03:00:00.000Z", now="2099-01-01T00:00:00.000Z"):
            with contextlib.redirect_stdout(io.StringIO()) as said, mock.patch.object(feed, "RELEASES", ((release, ""),)), \
                    mock.patch.object(format_time.time, "time", return_value=feed.unix(now)):
                code = format_time.main(folder)
            self.assertEqual(code == 0, said.getvalue().endswith("Good.\n"))
            return code
        late = "2098-01-01T00:00:00.000Z"
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(answer(late), 1)  # nothing to compare with
            paths = []
            for name, text in self.files().items():
                if name.startswith("feed/") and name.endswith(".json") and name != "feed/all.json":    # it holds no time
                    paths.append(pathlib.Path(folder, name.removeprefix("feed/")))
                    paths[-1].parent.mkdir(parents=True, exist_ok=True)
                    paths[-1].write_text(text)
            self.assertEqual((answer(), answer(late), answer(late, now="2097-01-01T00:00:00.000Z")), (1, 0, 1))  # the same time is not later
            self.assertEqual(len(paths), 2 + 2 + 1 + 7)
            for path in paths:
                text = path.read_text()
                path.unlink()
                self.assertEqual(answer(late), 1, path)
                path.write_text(text)
            for name, field in (("stix/all.json", "modified"), ("misp/manifest.json", "timestamp")):
                path = pathlib.Path(folder, name)
                text = path.read_text()
                path.write_text(re.sub(f'"{field}": "[^"]*"', f'"{field}": "{late if field == "modified" else feed.unix(late)}"', text, count=1))
                self.assertEqual(answer(late), 1, name)
                path.write_text(text)


if __name__ == "__main__":
    unittest.main()
