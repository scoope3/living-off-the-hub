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
from datetime import datetime, timezone

NS = uuid.uuid5(uuid.NAMESPACE_URL, "https://scoope3.github.io/living-off-the-hub/")
STIX_ID = re.compile(r"indicator--[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
COLUMNS = ["type", "value", "role", "case", "scopes", "evidence_types", "recorded", "linked_to", "source", "details", "description"]
TYPES = {"url": "Repository or page", "domain": "Domain", "ip": "IP address", "package": "Package",
         "contract_address": "Smart contract", "crypto_address": "Wallet", "sha256": "File hash", "email": "E-mail"}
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
MISP_TYPES = {"email": "email-src", "ip": "ip-dst", "package": "other", "contract_address": "other", "crypto_address": "other"}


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
            if kind and value:  # an old version may hold a broken row
                listed.setdefault(case, set()).add((kind, value))
    return {case: {attribute_id(case, *pair) for pair in pairs} for case, pairs in listed.items()}


class Feed:
    def __init__(self, cases, root, start):
        self.rows, self.titles, self.changed, self.created = [], {}, {}, {}
        # A change of the format, or of the feed files that hold the marks, is a change of every event.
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
                    self.rows.append({k: case if k == "case" else row[k] for k in COLUMNS})
            files = path.parent / "files.csv"
            if files.is_file():
                with files.open(encoding="utf-8", newline="") as f:
                    known = {r["value"] for r in self.rows if r["case"] == case and r["type"] == "sha256"}
                    for row in (r for r in csv.DictReader(f) if r["sha256"] not in known):
                        self.rows.append({**dict.fromkeys(COLUMNS, ""), "type": "sha256", "value": row["sha256"], "case": case,
                                          "role": row["kind"] or "file", "linked_to": row["delivered_by"], "source": row["source"],
                                          "evidence_types": "file_hash", "description": "File named in the case"})
        if not self.rows:
            raise ValueError("the case repository holds no indicators")
        for row in self.rows:
            if row["type"] not in TYPES:
                raise ValueError(f"unknown indicator type {row['type']!r}")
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
        self.stix_objects, self.misp_attributes = {}, {}
        for path in sorted((cases / "feed").glob("*.stix2.json")):
            for item in json.loads(path.read_text(encoding="utf-8"))["objects"]:
                if not STIX_ID.fullmatch(item["id"]):  # the first day file has ids that no STIX tool accepts
                    item["id"] = f"indicator--{uuid.uuid5(NS, item['id'])}"
                self.stix_objects[item["name"]] = item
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
        return self.misp_attributes[MISP_TYPES.get(row["type"], row["type"]), row["value"]]

    def context_only(self, row):
        """Never meant for detection, whatever an older day file says: commit authors, and hosts that only showed the same page."""
        return row["type"] == "email" or row["evidence_types"] == "same_page_host"

    def marked(self, row):
        return self.published(row)["to_ids"] and not self.context_only(row)

    def csv(self):
        out = io.StringIO()
        writer = csv.DictWriter(out, COLUMNS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(self.rows)
        return out.getvalue()

    def hosts(self):
        """Domains and addresses Groundwork marks for detection."""
        good = {r["value"] for r in self.rows if r["type"] in ("domain", "ip") and self.marked(r)}
        return "".join(f"{h}\n" for h in sorted(good))

    def stix(self, case_url):
        """The objects Groundwork published for what is current and labelled malicious, and a report per case."""
        objects, reports = {}, []
        for case, title in self.titles.items():
            refs = []
            for row in (r for r in self.rows if r["case"] == case):
                item = self.stix_objects[f'{row["type"]} {row["value"]}']
                if "malicious-activity" in item["labels"] and not self.context_only(row):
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
            dates = []
            for row in {(r["type"], r["value"]): r for r in self.rows if r["case"] == case}.values():
                old = self.published(row)
                attributes.append({"uuid": attribute_id(case, row["type"], row["value"]),
                                   "type": old["type"], "category": old["category"], "value": row["value"], "to_ids": self.marked(row),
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
