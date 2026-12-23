"""Build the feed from a small case repository and read it the way a subscriber does."""
import contextlib
import csv
import importlib.util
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
import master  # noqa: E402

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

    def git(self, *args, **more):
        subprocess.run(["git", "-C", str(self.repo), "-c", "user.name=t", "-c", "user.email=t@example.org", *args], check=True, **more)

    def commit(self, day):
        self.git("add", "-A")
        self.git("commit", "-qm", "x", env={"GIT_COMMITTER_DATE": day, "GIT_AUTHOR_DATE": day, "PATH": "/usr/bin:/bin:/usr/local/bin"})

    def write(self, rows):
        body = "".join(f"{t},{v},{EVIDENCE.get(t, 'e')},operator,role,words,,2026-01-01,,readme,\n" for t, v, *_ in rows)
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
        self.assertEqual({o["name"] for o in bundle}, {"Case one", "domain bad.example", "url https://github.com/a/<b>", "package pypi:some-tool",
                                                      "contract_address 0xc0", "crypto_address 0xa1"})
        self.assertEqual(bundle[0]["object_refs"], sorted([IDS[0], f"indicator--{uuid.uuid5(feed.NS, IDS[3])}", *IDS[4:]]))
        self.assertEqual(files["feed/hosts.txt"], "bad.example\n")
        self.assertEqual(len(list(csv.DictReader(io.StringIO(files["feed/indicators.csv"])))), len(ROWS))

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
        self.assertEqual(len(shown), 4 + len(ROWS) + 3)  # each row is of a type of its own, and a type without rows has no line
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
                        self.assertEqual([(o["labels"], o.get("description")) for o in found], [(["malicious-activity", "x"], None)] if wanted else [])
                        self.assertEqual(value in [o.get("value") for o in objects if o["type"] == seen_as], name == "all" and not wanted)
                        self.assertIn("package pypi:some-tool", [o.get("name") for o in objects])
                    for folder in ("feed/misp/", "feed/all/misp/"):
                        events = [json.loads(v)["Event"] for k, v in files.items() if k.startswith(folder) and '"Event"' in v]
                        self.assertEqual([a["to_ids"] for x in events for a in x["Attribute"] if a["value"] == value], [wanted])
                    self.assertEqual([r["warning"] for r in csv.DictReader(io.StringIO(files["feed/all.csv"])) if r["value"] == value],
                                     ["" if wanted else "not for detection"])

    def test_each_marking_evidence_type(self):
        for kind in ("lure_repo", "lure_delivery_domain", "lure_page_host", "lure_page_site", "next_stage_host", "archive_path_host", "clickfix_page_host",
                     "loader_script_host", "installer_host", "remote_access_relay", "backdoor_c2", "stealer_c2", "stealer_config_c2", "third_party_c2", "dead_drop"):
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
        for rows in ([], [("domain", "=1+1", "", True, [])], [("url", " =1+1", "", True, [])], [("url", "\uff1d1", "", True, [])],
                     [("url", "a\u202eb", "", True, [])], [("domain", "github.com", "", True, [])], [("domain", "vercel.app", "", True, [])], [("ip", "224.0.0.1", "", True, [])], [("domain", "x y#z", "", True, [])],
                     [("ip", "0.0.0.0/0", "", True, [])], [("url", "https://x.example/a@b.example", "", True, [])]):
            with self.subTest(rows):
                self.write(rows)
                self.assertRaises(ValueError, self.files)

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
                {"id": f"indicator--{uuid.UUID(int=9)}", "name": "url https://pages.example/x/y", "labels": ["x"]} if name == "stix2" else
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
        self.assertIn("Repositories (1)", files["indicators.html"])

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
                                 ["someone@example.org", basis, "may belong to a victim"] if basis else ["", "", ""])
                self.assertEqual("1 with the owner's e-mail address" in self.files()["indicators.html"], bool(basis))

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
        self.assertEqual(said.getvalue(), "1 links from e-mail rows to repositories that are not listed were left out\n")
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
                         {"domain": "", "ip": "not for detection", "url": "", "email": "may belong to a victim", "package": "",
                          "contract_address": "", "crypto_address": ""})
        self.assertEqual([r["warning"] for r in self.table("feed/by-type/ip-addresses.csv")], ["not for detection"])
        self.assertIn("None of these are for detection. The warning column says so.", files["indicators.html"])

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
            self.assertEqual((item["id"], item["created"], item["modified"]), (IDS[4], STIX["created"], feed.FORMAT_TIME))
            self.assertEqual(item["external_references"], [{"source_name": "OSV", "external_id": "MAL-2026-1", "url": "https://osv.dev/vulnerability/MAL-2026-1"}])

    def test_package_object_keeps_a_later_time_and_a_quoted_name(self):
        row = {"value": "npm:@a/b'c", "details": "public_record=other"}
        self.assertEqual(feed.package_object(row, {"modified": "2099-01-01T00:00:00.000Z"}),
                         {"modified": "2099-01-01T00:00:00.000Z", "pattern": "[software:name = '@a/b\\'c' AND software:x_registry = 'npm']"})
        self.assertEqual(feed.package_object({**row, "value": "no-registry"}, {"modified": "x"}), {"modified": "x"})
        odd = {"value": "npm:x", "details": "public_record=MAL-\uff12\uff10\uff12\uff16-1"}
        self.assertNotIn("external_references", feed.package_object(odd, {"modified": "x"}))

    @unittest.skipUnless(importlib.util.find_spec("stix2"), "needs stix2")
    def test_package_pattern_loads_with_the_stix2_library(self):
        import stix2
        for item in self.packages():
            self.assertEqual(stix2.parse(item).pattern, "[software:name = 'some-tool' AND software:x_registry = 'pypi']")

    def test_the_page_names_only_warnings_that_the_column_holds(self):
        files = self.files()
        text, = re.findall(r"One list with the cases of each indicator\. ([^<]*)", files["indicators.html"])
        self.assertEqual(text, "E-mail addresses may belong to victims, and some other indicators are not for detection. The warning column marks them.")
        warnings = {r["type"]: r["warning"] for r in csv.DictReader(io.StringIO(files["feed/all.csv"]))}
        self.assertEqual((warnings["email"], warnings["ip"]), ("may belong to a victim", "not for detection"))
        self.assertEqual((warnings["url"], "repositor" in text.lower()), ("", False))
        self.assertIn("Some may belong to victims.", files["indicators.html"])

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
        for value, name, title in (("AS64500", "autonomous-systems", "Autonomous systems"), ("somebody", "publisher-accounts", "Publisher accounts")):
            for path in ("feed/indicators.csv", "feed/all.csv", f"feed/by-type/{name}.csv"):
                self.assertEqual([r["warning"] for r in csv.DictReader(io.StringIO(files[path])) if r["value"] == value], ["not for detection"])
            self.assertNotIn(value, files["feed/stix/bundle.json"] + files["feed/stix/all.json"] + files["feed/hosts.txt"])
            self.assertIn(f"{title} (1)", files["indicators.html"])
        self.assertNotIn("File hashes", files["indicators.html"])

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
                         {("one", "domain"): "", ("one", "ip"): "not for detection", ("one", "email"): "may belong to a victim", ("one", "url"): "",
                          ("one", "package"): "", ("one", "contract_address"): "", ("one", "crypto_address"): "", ("two", "domain"): "not for detection"})

    def test_full_stix_has_no_pattern_for_addresses_and_unmarked_hosts(self):
        objects = json.loads(self.files()["feed/stix/all.json"])["objects"]
        labels = {o["name"]: o["labels"] for o in objects if o["type"] == "indicator"}
        self.assertEqual(labels, {f"{t} {v}": label for t, v, _, _, label in ROWS if "malicious-activity" in label})
        by_id = {o["id"]: o for o in objects}
        notes = {o["abstract"]: [by_id[i] for i in o["object_refs"]] for o in objects if o["type"] == "note"}
        mail, = notes["These e-mail addresses may belong to a victim"]
        host, = notes["These hosts are not for detection"]
        marking, = mail.pop("object_marking_refs")
        self.assertIn("may belong to a victim", by_id[marking]["definition"]["statement"])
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
        for page in ("indicators.html", "feed/all/misp/index.html"):
            self.assertIn("not both", files[page])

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
            self.assertEqual(sorted(o.type for o in bundle.objects),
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


if __name__ == "__main__":
    unittest.main()
