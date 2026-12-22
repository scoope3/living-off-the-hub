"""The feeds of all indicators together: each indicator once, by type and not by case.

This is a file of its own because the events of the case feed carry the time of the last change of feed.py.
"""
import csv
import hashlib
import io
import json
import re
import unicodedata
import uuid
from datetime import datetime, timezone

import feed

COLUMNS = ["type", "value", "role", "cases", "scopes", "evidence_types", "recorded", "linked_to", "source", "details", "description", "warning"]
OWNER = ["owner_email", "owner_email_warning"]  # only in the list of repositories
WARNING = "may belong to a victim"
GROUPS = {"repositories": "Repositories", "pages": "Pages", "domains": "Domains", "ip-addresses": "IP addresses",
          "email-addresses": "E-mail addresses", "packages": "Packages", "file-hashes": "File hashes",
          "smart-contracts": "Smart contracts", "wallets": "Wallets"}
GROUP_OF = {"domain": "domains", "ip": "ip-addresses", "email": "email-addresses", "package": "packages", "sha256": "file-hashes",
            "contract_address": "smart-contracts", "crypto_address": "wallets"}
REPOSITORY = re.compile(r"https://github\.com/[^/?#]+/[^/?#]+/?")
OBSERVABLES = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")  # the namespace STIX 2.1 sets for the ids of observables


def group(kind, value):
    if kind == "url":
        return "repositories" if REPOSITORY.fullmatch(value) else "pages"
    return GROUP_OF[kind]


def safe(text, address=False, package=False):
    """The checks of feed.py on a finished cell, because joined cells and copied objects are new text."""
    if any(unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp") for c in text):
        raise ValueError("a cell of the full list holds a control character")
    if not package and unicodedata.normalize("NFKC", text).lstrip()[:1] in tuple("=+-@"):
        raise ValueError("a cell of the full list could run in a spreadsheet")
    if not address and feed.MAIL.search(text):
        raise ValueError("a cell of the full list holds an e-mail address in the wrong place")
    return text


def once_listed(cases, start):
    """(case, type, value) of everything the cases have listed since the feed started."""
    names = re.compile(r"cases/([a-z0-9-]+)/(indicators|files)\.csv")
    commits = feed.git(cases, "log", "-1", f"--before=@{start}", "--format=%H", "--", "cases").split()
    commits += feed.git(cases, "log", "--full-history", f"--since=@{start}", "--format=%H", "--", "cases").split()
    blobs = set()  # each version of a file is read once
    for commit in commits:
        for line in feed.git(cases, "ls-tree", "-r", commit, "--", "cases").splitlines():
            meta, path = line.split("\t", 1)
            if m := names.fullmatch(path):
                blobs.add((m[1], m[2], meta.split()[2]))
    listed = set()
    for case, name, blob in blobs:
        for row in csv.DictReader(io.StringIO(feed.git(cases, "cat-file", "blob", blob), newline="")):
            kind, value = ("sha256", row.get("sha256")) if name == "files" else (row.get("type"), row.get("value"))
            if kind in feed.TYPES and value:  # an old version may hold a broken row
                listed.add((case, kind, value))
    return listed


class Master:
    def __init__(self, source, cases, root, start):
        self.feed, self.start = source, start
        self.found = {}  # (type, value) -> its rows in the cases
        for row in source.rows:
            self.found.setdefault((row["type"], row["value"]), []).append(row)
        self.found = dict(sorted(self.found.items()))
        owners = {}
        for row in source.rows:
            if row["type"] == "email":
                owners.setdefault(row["linked_to"], set()).add(row["value"])
        self.groups = {name: [] for name in GROUPS}
        for (kind, value), rows in self.found.items():
            row = {k: "; ".join(sorted({r[k] for r in rows} - {""})) for k in COLUMNS if k not in ("cases", "warning")}
            row["cases"] = "; ".join(sorted({r["case"] for r in rows}))
            row["recorded"] = min((r["recorded"] for r in rows if r["recorded"]), default="")
            row["warning"] = WARNING if kind == "email" else ""
            name = group(kind, value)
            if name == "repositories":
                row["owner_email"] = "; ".join(sorted(owners.get(value, ())))
                row["owner_email_warning"] = WARNING if row["owner_email"] else ""
            for key, cell in row.items():
                safe(cell, key == "owner_email" or (key, kind) == ("value", "email"), (key, kind) == ("value", "package"))
            self.groups[name].append(row)

        listed = once_listed(cases, start) | {(r["case"], r["type"], r["value"]) for r in source.rows}
        self.withdrawn = {name: set() for name in GROUPS}
        own = feed.last_change(root, "master.py")
        self.changed = {}  # type of indicator -> when a case that lists or listed one last changed
        for case, kind, value in listed:
            name = group(kind, value)
            self.changed[name] = max(self.changed.get(name, own), source.changed[case])
            if (kind, value) not in self.found:
                self.withdrawn[name].add((kind, value))

    @staticmethod
    def table(rows, columns):
        out = io.StringIO()
        writer = csv.DictWriter(out, columns, lineterminator="\n", extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
        return out.getvalue()

    def csv(self):
        return self.table(sorted((r for rows in self.groups.values() for r in rows), key=lambda r: (r["type"], r["value"])), COLUMNS)

    def by_type(self):
        """name of the type -> CSV"""
        return {name: self.table(rows, COLUMNS + OWNER if name == "repositories" else COLUMNS) for name, rows in self.groups.items()}

    def stix(self):
        """The objects Groundwork published, with their labels. E-mail addresses are observables and not indicators."""
        def moment(stamp):
            return datetime.fromtimestamp(stamp, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        objects, addresses = [], []
        for (kind, value), rows in self.found.items():
            if kind == "email":
                key = uuid.uuid5(OBSERVABLES, json.dumps({"value": value}, ensure_ascii=False, separators=(",", ":")))
                addresses.append({"type": "email-addr", "spec_version": "2.1", "id": f"email-addr--{key}", "value": value})
                continue
            item = dict(self.feed.stix_objects[f"{kind} {value}"])
            if "malicious-activity" in item["labels"] and all(self.feed.context_only(r) for r in rows):
                item["labels"] = [x for x in item["labels"] if x != "malicious-activity"]
                item["modified"] = max(item["modified"], moment(self.changed[group(kind, value)]))
                if not item["labels"]:  # STIX has no empty lists
                    del item["labels"]
            for text in item.values():
                safe(str(text))
            objects.append(item)
        if addresses:
            objects += addresses + [{
                "type": "note", "spec_version": "2.1", "id": f"note--{uuid.uuid5(feed.NS, 'all-note|email')}",
                "created": moment(self.start), "modified": moment(max(self.start, self.changed["email-addresses"])),
                "abstract": f"These e-mail addresses {WARNING}",
                "content": f"Author addresses on commits in lure repositories. Each one {WARNING}. They are context and not for detection.",
                "object_refs": [a["id"] for a in addresses]}]
        digest = hashlib.sha256(json.dumps(objects, sort_keys=True).encode()).hexdigest()
        return feed.dump({"type": "bundle", "id": f"bundle--{uuid.uuid5(feed.NS, 'all|' + digest)}", "objects": objects})

    def misp(self):
        """path -> text of a MISP feed like the one in feed.py, with one event per type of indicator."""
        def attribute_id(kind, value):
            return str(uuid.uuid5(feed.NS, "|".join(("all-attribute", kind, value))))
        files, manifest, hashes = {}, {}, []
        org = {"name": "Groundwork", "uuid": str(uuid.uuid5(feed.NS, "org"))}
        for name, changed in sorted(self.changed.items()):
            key, stamp = str(uuid.uuid5(feed.NS, "all-event|" + name)), str(changed)
            attributes = []
            for row in self.groups[name]:
                kind, value = row["type"], row["value"]
                rows = self.found[kind, value]
                old = self.feed.published(rows[0])
                comment = "; ".join(filter(None, (row["role"], row["description"], row["warning"], f'Cases: {row["cases"]}')))
                attributes.append({"uuid": attribute_id(kind, value), "type": old["type"], "category": old["category"], "value": value,
                                   "to_ids": any(self.feed.marked(r) for r in rows), "deleted": False, "comment": safe(comment),
                                   "timestamp": stamp, "distribution": "5"})
                hashes.append(f"{hashlib.md5(value.encode(), usedforsecurity=False).hexdigest()},{key}")
            attributes += [{"uuid": i, "type": "other", "category": "Other", "value": "deleted", "to_ids": False, "deleted": True,
                            "comment": "Withdrawn", "timestamp": stamp, "distribution": "5"}
                           for i in sorted(attribute_id(*pair) for pair in self.withdrawn[name])]
            day = min((r["recorded"] for r in self.groups[name] if r["recorded"]),
                      default=f"{datetime.fromtimestamp(changed, timezone.utc):%Y-%m-%d}")
            meta = {"info": f"Groundwork, all cases: {GROUPS[name]}", "date": day, "analysis": "2", "threat_level_id": "2",
                    "timestamp": stamp, "Orgc": org, "Tag": [{"name": "tlp:clear", "colour": "#ffffff"}]}
            manifest[key] = meta
            files[f"{key}.json"] = feed.dump({"Event": {**meta, "uuid": key, "published": True, "publish_timestamp": stamp,
                                                        "Attribute": attributes}})
        files["manifest.json"] = feed.dump(manifest)
        files["hashes.csv"] = "".join(f"{h}\n" for h in hashes)
        return files
