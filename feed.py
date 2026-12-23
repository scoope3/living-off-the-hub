"""The indicator feed on the website, made from a local checkout of the Groundwork case repository.

One current list, in the forms that tools subscribe to: a MISP feed, a STIX 2.1 bundle, CSV and a plain host list.
Anything that does not have the expected form stops the build, so the last good website stays up.
"""
import csv
import hashlib
import io
import ipaddress
import json
import re
import subprocess
import unicodedata
import uuid
from collections import Counter
from datetime import datetime, timezone

# When the form of what we send last changed. Raise it by hand with such a change, to a time later than any the live feeds have sent.
FORMAT_TIME = "2026-12-23T01:40:00.000Z"
NS = uuid.uuid5(uuid.NAMESPACE_URL, "https://scoope3.github.io/living-off-the-hub/")
STIX_ID = re.compile(r"indicator--[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
COLUMNS = ["type", "value", "role", "case", "scopes", "evidence_types", "recorded", "linked_to", "source", "details", "description"]
TYPES = {"url": "Repository or page", "domain": "Domain", "ip": "IP address", "package": "Package",
         "contract_address": "Smart contract", "crypto_address": "Wallet", "sha256": "File hash", "email": "E-mail",
         "asn": "Autonomous system", "publisher_account": "Publisher account"}
WARNING = "may belong to a victim"
NO_DETECTION = "not for detection"
HOST = re.compile(r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}")
MAIL = re.compile(r"[\w.+-]+@(?:[a-z0-9-]+\.)+[a-z]{2,24}(?![\w-])", re.I)  # not name@1.2.3 of a package, not a /@user/ path
# Services everybody uses. One of these as a bare host is a mistake in the source, and blocking it would hurt people.
SHARED = {"github.com", "github.io", "githubusercontent.com", "raw.githubusercontent.com", "gitlab.com", "google.com", "share.google",
          "telegra.ph", "t.me", "telegram.org", "mediafire.com", "dropbox.com", "discord.com", "cloudflare.com", "workers.dev",
          "pages.dev", "sslip.io", "docs.google.com", "drive.google.com", "sites.google.com", "gist.github.com", "vercel.app", "web.app",
          "firebaseapp.com", "netlify.app", "herokuapp.com", "onrender.com", "gitbook.io", "notion.site", "blogspot.com", "wordpress.com",
          "medium.com", "youtube.com", "youtu.be", "bit.ly", "discord.gg", "discordapp.com", "cdn.discordapp.com", "codeload.github.com",
          "objects.githubusercontent.com", "gist.githubusercontent.com", "bitbucket.org", "huggingface.co", "registry.npmjs.org",
          "files.pythonhosted.org", "pythonhosted.org", "windows.net", "azurewebsites.net", "cloudfront.net", "apple.com", "pypi.org", "npmjs.com", "microsoft.com", "amazonaws.com"}
# The evidence that marks a host or a link for detection, by the rule of Groundwork's own feed files.
DETECT = {"lure_repo", "lure_delivery_domain", "lure_page_host", "lure_page_site", "next_stage_host", "archive_path_host", "clickfix_page_host",
          "loader_script_host", "installer_host", "remote_access_relay", "backdoor_c2", "stealer_c2", "stealer_config_c2", "third_party_c2", "dead_drop"}
# Known evidence that marks nothing by itself. Groundwork marks a host that has only a sandbox_result; we do not, because METHOD.md does not explain it.
CONTEXT = {"same_page_host", "decoded_server", "sandbox_result"}
# The evidence that makes an indicator of another type malicious.
OTHER = {"package": {"malicious_package"}, "contract_address": {"resolver_contract"}, "crypto_address": {"deployer_wallet"}, "sha256": {"file_hash"}}
EMPTY_FILE = hashlib.sha256(b"").hexdigest()
MISP_TYPES = {"email": "email-src", "ip": "ip-dst", "package": "other", "contract_address": "other", "crypto_address": "other",
              "asn": "AS", "publisher_account": "github-username"}


def dump(data):
    return json.dumps(data, indent=1, ensure_ascii=False) + "\n"


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, encoding="utf-8", check=True).stdout


def commit_times(repo, path):
    """Unix times of the commits that touched a path, newest first."""
    times = [int(t) for t in git(repo, "log", "--format=%ct", "--", path).split()]
    if not times:
        raise ValueError(f"no commit found for {path} in {repo}")
    return times


def last_change(repo, path):
    return commit_times(repo, path)[0]


def evidence(row):
    return {t.strip() for t in row["evidence_types"].split(";")} - {""}


def marked(row):
    """For detection: a file hash, a host or a link, by its evidence. The case row decides, because the day files are not written anew."""
    if row["type"] == "sha256":
        return bool(evidence(row) & OTHER["sha256"] and re.fullmatch("[0-9a-f]{64}", row["value"]) and row["value"] != EMPTY_FILE)
    return row["type"] in ("domain", "ip", "url") and bool(evidence(row) & DETECT)


def in_stix(row):
    """Malicious, so an indicator in the STIX files."""
    return marked(row) or row["type"] in ("package", "contract_address", "crypto_address") and bool(evidence(row) & OTHER[row["type"]])


def warning(rows):
    """The warning beside one indicator, from its rows."""
    return WARNING if rows[0]["type"] == "email" else "" if any(in_stix(r) for r in rows) else NO_DETECTION


def plain(word):
    """A word of the data as it may stand in the public build log."""
    return word if re.fullmatch("[a-z0-9_]{1,40}", word) else "(not a plain word)"


def package_object(row, item):
    """The published object of a package with its registry in the pattern, because other registries can hold an honest package of that name."""
    def quoted(text):
        return "'" + text.replace("\\", "\\\\").replace("'", "\\'") + "'"
    if ":" not in row["value"]:
        return item
    registry, name = row["value"].split(":", 1)
    item = {**item, "pattern": f"[software:name = {quoted(name)} AND software:x_registry = {quoted(registry)}]", "modified": max(item["modified"], FORMAT_TIME)}
    if m := re.search(r"(?:^|; )public_record=(MAL-[0-9]{4}-[0-9]+)(?:;|$)", row["details"]):
        item["external_references"] = [{"source_name": "OSV", "external_id": m[1], "url": f"https://osv.dev/vulnerability/{m[1]}"}]
    return item


def attribute_id(case, kind, value):
    return str(uuid.uuid5(NS, "|".join(("attribute", case, kind, value))))


def once_listed(cases, start):
    """case -> attribute ids of everything the case has listed since the feed started. Values are not kept."""
    names = re.compile(r"cases/([a-z0-9-]+)/(indicators|files)\.csv")
    blobs = set()  # (case, kind of file, blob id): each version of a file is read once
    for commit in git(cases, "log", "-1", f"--before=@{start}", "--format=%H", "--", "cases").split():
        for line in git(cases, "ls-tree", "-r", commit, "--", "cases").splitlines():
            meta, path = line.split("\t", 1)
            if m := names.fullmatch(path):
                blobs.add((m[1], m[2], meta.split()[2]))
    for line in git(cases, "log", f"--since=@{start}", "-m", "--raw", "--no-abbrev", "--no-renames", "--format=", "--", "cases").splitlines():
        meta, path = line.split("\t", 1)
        if (m := names.fullmatch(path)) and not meta.endswith("D"):
            blobs.add((m[1], m[2], meta.split()[3]))
    order = sorted(blobs)
    out = subprocess.run(["git", "-C", str(cases), "cat-file", "--batch"], input="".join(f"{b}\n" for _, _, b in order).encode(),
                         capture_output=True, check=True).stdout
    listed, at = {}, 0
    for case, name, _ in order:
        end = out.index(b"\n", at)
        size = int(out[at:end].split()[2])
        text, at = out[end + 1:end + 1 + size].decode("utf-8", "replace"), end + 2 + size
        for row in csv.DictReader(io.StringIO(text, newline="")):
            kind, value = ("sha256", row.get("sha256")) if name == "files" else (row.get("type"), row.get("value"))
            if kind in TYPES and value:  # an old version may hold a broken row
                listed.setdefault(case, set()).add((kind, value))
    return {case: {attribute_id(case, *pair) for pair in pairs} for case, pairs in listed.items()}


class Feed:
    def __init__(self, cases, root, start):
        self.rows, self.titles, self.changed, self.created = [], {}, {}, {}
        strange = Counter()
        # A change of the format, or of the feed files, is a change of every event.
        shared = max(last_change(root, "feed.py"), last_change(cases, "feed"))
        for path in sorted((cases / "cases").glob("*/indicators.csv")):
            case = path.parent.name
            title = (path.parent / "index.md").read_text(encoding="utf-8").split("\n", 1)[0]
            if not re.fullmatch(r"[a-z0-9-]+", case) or not title.startswith("# "):
                raise ValueError(f"unexpected case folder: {case!r}")
            self.titles[case] = title[2:].strip()
            times = commit_times(cases, f"cases/{case}")
            self.changed[case], self.created[case] = max(shared, times[0]), times[-1]
            with path.open(encoding="utf-8", newline="") as f:
                for row in csv.DictReader(f):
                    if row["type"] in TYPES:
                        self.rows.append({k: case if k == "case" else row[k] for k in COLUMNS})
                    else:  # left out and not a stop, so that what was withdrawn still leaves the feeds
                        strange[plain(row["type"])] += 1
            files = path.parent / "files.csv"
            if files.is_file():
                with files.open(encoding="utf-8", newline="") as f:
                    known = {r["value"] for r in self.rows if r["case"] == case and r["type"] == "sha256"}
                    for row in (r for r in csv.DictReader(f) if r["sha256"] not in known):
                        self.rows.append({**dict.fromkeys(COLUMNS, ""), "type": "sha256", "value": row["sha256"], "case": case,
                                          "role": row["kind"] or "file", "linked_to": row["delivered_by"], "source": row["source"],
                                          "evidence_types": "file_hash", "description": "File named in the case"})
        for name, count in sorted(strange.items()):
            print(f"unknown indicator type {name} on {count} rows: left out of every file")
        if not self.rows:
            raise ValueError("the case repository holds no indicators")
        for row in self.rows:
            for key, cell in row.items():
                if any(unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp") for c in cell):
                    raise ValueError(f"a cell of case {row['case']} holds a control character")
                scoped_package = key == "value" and row["type"] == "package"
                if not scoped_package and unicodedata.normalize("NFKC", cell).lstrip()[:1] in tuple("=+-@"):
                    raise ValueError(f"a cell of case {row['case']} could run in a spreadsheet")
                if MAIL.search(cell) and (key != "value" or row["type"] != "email"):
                    raise ValueError(f"a cell of case {row['case']} holds an e-mail address in the wrong place")
            if row["type"] == "domain" and (not HOST.fullmatch(row["value"]) or row["value"].removeprefix("www.") in SHARED):
                raise ValueError(f"case {row['case']} lists something that must not be blocked as a host")
            if row["type"] == "ip" and (not (ip := ipaddress.ip_address(row["value"])).is_global or ip.is_multicast):
                raise ValueError(f"case {row['case']} lists an address that is not a public one")
        judged = [r for r in self.rows if r["type"] in ("domain", "ip", "url") or r["type"] in OTHER]
        unknown = Counter(plain(t) for r in judged for t in evidence(r) - CONTEXT - OTHER.get(r["type"], DETECT))
        for name, count in sorted(unknown.items()):
            print(f"unknown evidence type {name} on {count} rows: it marks nothing for detection")
        if bare := sum(not evidence(r) for r in judged):
            print(f"no evidence type on {bare} rows: they are not for detection")
        if odd := sum(r["type"] == "sha256" and "file_hash" in evidence(r) and not marked(r) for r in self.rows):
            print(f"{odd} file hashes do not have the expected form: they are not for detection")
        self.stix_objects, self.misp_attributes = {}, {}
        for path in sorted((cases / "feed").glob("*.stix2.json")):
            for item in json.loads(path.read_text(encoding="utf-8"))["objects"]:
                if not STIX_ID.fullmatch(item["id"]):  # the first day file has ids that no STIX tool accepts
                    item["id"] = f"indicator--{uuid.uuid5(NS, item['id'])}"
                self.stix_objects[item["name"]] = item
        for name in {f'{r["type"]} {r["value"]}' for r in self.rows if in_stix(r)}:
            item = self.stix_objects[name]
            if "malicious-activity" not in item["labels"]:  # first published as context: without the label, and with a sentence that says so
                item["labels"] = ["malicious-activity", *item["labels"]]
                item.pop("description", None)
        for row in (r for r in self.rows if r["type"] == "package"):
            name = f'package {row["value"]}'
            self.stix_objects[name] = package_object(row, self.stix_objects[name])
        for path in sorted((cases / "feed").glob("*.misp.json")):
            for item in json.loads(path.read_text(encoding="utf-8"))["Event"]["Attribute"]:
                self.misp_attributes[item["type"], item["value"]] = item
        self.updated = datetime.fromtimestamp(max(last_change(cases, "cases"), last_change(cases, "feed")), timezone.utc)
        self.count = len({(r["type"], r["value"]) for r in self.rows})

        self.withdrawn = {}
        current = {attribute_id(r["case"], r["type"], r["value"]) for r in self.rows}
        for case, ids in once_listed(cases, start).items():
            if gone := sorted(ids - current):
                self.withdrawn[case] = gone
        for case in self.withdrawn.keys() - self.titles.keys():
            self.changed[case] = max(shared, last_change(cases, f"cases/{case}"))

    def published(self, row):
        """The attribute Groundwork published for a row."""
        old = self.misp_attributes[MISP_TYPES.get(row["type"], row["type"]), row["value"]]
        # The day files call every account a GitHub user, also one of a package registry.
        return {**old, "type": "other", "category": "Other"} if row["type"] == "publisher_account" else old

    def csv(self):
        out = io.StringIO()
        writer = csv.DictWriter(out, [*COLUMNS, "warning"], lineterminator="\n")
        writer.writeheader()
        writer.writerows({**r, "warning": warning([r])} for r in self.rows)
        return out.getvalue()

    def hosts(self):
        """Domains and addresses Groundwork marks for detection."""
        good = {r["value"] for r in self.rows if r["type"] in ("domain", "ip") and marked(r)}
        return "".join(f"{h}\n" for h in sorted(good))

    def stix(self, case_url):
        """The objects Groundwork published for what is current and malicious, and a report per case."""
        objects, reports = {}, []
        for case, title in self.titles.items():
            refs = []
            for row in (r for r in self.rows if r["case"] == case and in_stix(r)):
                item = self.stix_objects[f'{row["type"]} {row["value"]}']
                objects[item["id"]] = item
                refs.append(item["id"])
            if not refs:
                continue
            first, changed = (datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
                              for t in (self.created[case], self.changed[case]))
            reports.append({"type": "report", "spec_version": "2.1", "id": f"report--{uuid.uuid5(NS, 'report|' + case)}",
                            "created": first, "modified": changed, "name": title, "report_types": ["indicator"],
                            "published": first, "object_refs": sorted(set(refs)),
                            "external_references": [{"source_name": "Groundwork", "url": case_url(case, "case-page")}]})
        body = reports + list(objects.values())
        digest = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
        return dump({"type": "bundle", "id": f"bundle--{uuid.uuid5(NS, digest)}", "objects": body})

    def misp(self, case_url):
        """path -> text of a MISP feed: manifest.json, hashes.csv and one event per case."""
        files, manifest, hashes = {}, {}, []

        def deleted(case):
            """MISP keeps what a feed stops sending, so a withdrawn indicator is sent as deleted, without its value."""
            return [{"uuid": i, "type": "other", "category": "Other", "value": "deleted", "to_ids": False, "deleted": True,
                     "comment": "Withdrawn", "timestamp": str(self.changed[case]), "distribution": "5"}
                    for i in self.withdrawn.get(case, [])]

        def event(case, info, day, attributes):
            key, stamp = str(uuid.uuid5(NS, "event|" + case)), str(self.changed[case])
            meta = {"info": info, "date": day, "analysis": "2", "threat_level_id": "2", "timestamp": stamp,
                    "Orgc": org, "Tag": [{"name": "tlp:clear", "colour": "#ffffff"}]}
            manifest[key] = meta
            files[f"{key}.json"] = dump({"Event": {**meta, "uuid": key, "published": True, "publish_timestamp": stamp,
                                                   "Attribute": attributes + deleted(case)}})
        org = {"name": "Groundwork", "uuid": str(uuid.uuid5(NS, "org"))}
        for case, title in self.titles.items():
            key, stamp = str(uuid.uuid5(NS, "event|" + case)), str(self.changed[case])
            attributes = [{"uuid": str(uuid.uuid5(NS, f"link|{case}")), "type": "link", "category": "External analysis",
                           "value": case_url(case, "case-page"), "to_ids": False, "comment": "Case page", "timestamp": stamp,
                           "distribution": "5"}]
            dates, good = [], {(r["type"], r["value"]) for r in self.rows if r["case"] == case and marked(r)}
            for row in {(r["type"], r["value"]): r for r in self.rows if r["case"] == case}.values():
                old = self.published(row)
                attributes.append({"uuid": attribute_id(case, row["type"], row["value"]),
                                   "type": old["type"], "category": old["category"], "value": row["value"],
                                   "to_ids": (row["type"], row["value"]) in good,
                                   "deleted": False,  # said aloud, so that one that came back is live again in MISP
                                   "comment": "; ".join(filter(None, (row["role"], row["description"]))), "timestamp": stamp,
                                   "distribution": "5"})
                hashes.append(f'{hashlib.md5(row["value"].encode(), usedforsecurity=False).hexdigest()},{key}')
                dates += [row["recorded"]] if row["recorded"] else []
            first = f"{datetime.fromtimestamp(self.created[case], timezone.utc):%Y-%m-%d}"
            event(case, f"Groundwork: {title}", min(dates, default=first), attributes)
        for case in sorted(self.withdrawn.keys() - self.titles.keys()):
            event(case, "Groundwork: withdrawn case", f"{datetime.fromtimestamp(self.changed[case], timezone.utc):%Y-%m-%d}", [])
        files["manifest.json"] = dump(manifest)
        files["hashes.csv"] = "".join(f"{h}\n" for h in hashes)
        return files
