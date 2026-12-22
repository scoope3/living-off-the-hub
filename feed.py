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
MAIL = re.compile(r"[^\s@]+@[^\s@]+\.[^\s@]+")
# Services everybody uses. One of these as a bare host is a mistake in the source, and blocking it would hurt people.
SHARED = {"github.com", "github.io", "githubusercontent.com", "raw.githubusercontent.com", "gitlab.com", "google.com", "share.google",
          "telegra.ph", "t.me", "telegram.org", "mediafire.com", "dropbox.com", "discord.com", "cloudflare.com", "workers.dev",
          "pages.dev", "sslip.io", "pypi.org", "npmjs.com", "microsoft.com", "amazonaws.com"}


def dump(data):
    return json.dumps(data, indent=1, ensure_ascii=False) + "\n"


def last_change(repo, path):
    """Unix time of the last commit that touched a path."""
    out = subprocess.run(["git", "-C", str(repo), "log", "-1", "--format=%ct", "--", path],
                         capture_output=True, text=True, check=True).stdout.strip()
    if not out:
        raise ValueError(f"no commit found for {path} in {repo}")
    return int(out)


class Feed:
    def __init__(self, cases, root):
        self.rows, self.titles, self.changed = [], {}, {}
        own = last_change(root, "feed.py")  # a change of the format is a change of every event
        for path in sorted((cases / "cases").glob("*/indicators.csv")):
            case = path.parent.name
            title = (path.parent / "index.md").read_text(encoding="utf-8").split("\n", 1)[0]
            if not re.fullmatch(r"[a-z0-9-]+", case) or not title.startswith("# "):
                raise ValueError(f"unexpected case folder: {case!r}")
            self.titles[case] = title[2:].strip()
            self.changed[case] = max(own, last_change(cases, f"cases/{case}"))
            with path.open(encoding="utf-8", newline="") as f:
                for row in csv.DictReader(f):
                    self.rows.append({k: case if k == "case" else row[k] for k in COLUMNS})
            files = path.parent / "files.csv"
            if files.is_file():
                with files.open(encoding="utf-8", newline="") as f:
                    for row in csv.DictReader(f):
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
            if row["type"] == "ip" and not ipaddress.ip_address(row["value"]).is_global:
                raise ValueError(f"case {row['case']} lists an address that is not a public one")
        self.stix_objects, self.misp_attributes = {}, {}
        for path in sorted((cases / "feed").glob("*.stix2.json")):
            for item in json.loads(path.read_text(encoding="utf-8"))["objects"]:
                if not STIX_ID.fullmatch(item["id"]):  # the first day file has ids that no STIX tool accepts
                    item["id"] = f"indicator--{uuid.uuid5(NS, item['id'])}"
                self.stix_objects[item["name"]] = item
        for path in sorted((cases / "feed").glob("*.misp.json")):
            for item in json.loads(path.read_text(encoding="utf-8"))["Event"]["Attribute"]:
                self.misp_attributes[item["value"]] = item
        self.updated = datetime.fromtimestamp(max(last_change(cases, "cases"), last_change(cases, "feed")), timezone.utc)
        self.count = len({(r["type"], r["value"]) for r in self.rows})

    def context_only(self, row):
        """Never meant for detection, whatever an older day file says: commit authors, and hosts that only showed the same page."""
        return row["type"] == "email" or row["evidence_types"] == "same_page_host"

    def marked(self, row):
        return self.misp_attributes[row["value"]]["to_ids"] and not self.context_only(row)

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
            first = min(objects[i]["created"] for i in refs)
            changed = datetime.fromtimestamp(self.changed[case], timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
            reports.append({"type": "report", "spec_version": "2.1", "id": f"report--{uuid.uuid5(NS, 'report|' + case)}",
                            "created": first, "modified": max(first, changed), "name": title, "report_types": ["indicator"],
                            "published": first, "object_refs": sorted(set(refs)),
                            "external_references": [{"source_name": "Groundwork", "url": case_url(case, "case-page")}]})
        body = reports + list(objects.values())
        digest = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
        return dump({"type": "bundle", "id": f"bundle--{uuid.uuid5(NS, digest)}", "objects": body})

    def misp(self, case_url):
        """path -> text of a MISP feed: manifest.json, hashes.csv and one event per case."""
        files, manifest, hashes = {}, {}, []
        org = {"name": "Groundwork", "uuid": str(uuid.uuid5(NS, "org"))}
        for case, title in self.titles.items():
            key, stamp = str(uuid.uuid5(NS, "event|" + case)), str(self.changed[case])
            attributes = [{"uuid": str(uuid.uuid5(NS, f"link|{case}")), "type": "link", "category": "External analysis",
                           "value": case_url(case, "case-page"), "to_ids": False, "comment": "Case page", "timestamp": stamp,
                           "distribution": "5"}]
            dates = []
            for row in {(r["type"], r["value"]): r for r in self.rows if r["case"] == case}.values():
                old = self.misp_attributes[row["value"]]
                attributes.append({"uuid": str(uuid.uuid5(NS, "|".join(("attribute", case, row["type"], row["value"])))),
                                   "type": old["type"], "category": old["category"], "value": row["value"], "to_ids": self.marked(row),
                                   "comment": "; ".join(filter(None, (row["role"], row["description"]))), "timestamp": stamp,
                                   "distribution": "5"})
                hashes.append(f'{hashlib.md5(row["value"].encode(), usedforsecurity=False).hexdigest()},{key}')
                dates += [row["recorded"]] if row["recorded"] else []
            meta = {"info": f"Groundwork: {title}", "date": min(dates), "analysis": "2", "threat_level_id": "2", "timestamp": stamp,
                    "Orgc": org, "Tag": [{"name": "tlp:clear", "colour": "#ffffff"}]}
            manifest[key] = meta
            files[f"{key}.json"] = dump({"Event": {**meta, "uuid": key, "published": True, "publish_timestamp": stamp,
                                                   "Attribute": attributes}})
        files["manifest.json"] = dump(manifest)
        files["hashes.csv"] = "".join(f"{h}\n" for h in hashes)
        return files
