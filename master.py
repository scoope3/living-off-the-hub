"""The feeds of all indicators together: each indicator once, by type and not by case.

This is a file of its own because the events of the case feed carry the time of the last change of feed.py.
"""
import csv
import hashlib
import io
import ipaddress
import json
import re
import unicodedata
import uuid
from datetime import datetime, timezone

import feed

COLUMNS = ["type", "value", "role", "cases", "scopes", "evidence_types", "recorded", "linked_to", "source", "details", "description", "warning"]
OWNER = ["owner_email", "owner_email_basis", "owner_email_warning"]  # only in the list of repositories
WARNING = "may belong to a victim"
NO_DETECTION = "not for detection"
BAR = " | "  # between several links or addresses in one cell
# The kinds of e-mail rows that name the owner of a repository, and why. Any other kind does not fill owner_email.
# The first one that fits counts.
BASIS = {"lure_commit_author": "commit author, linked by GitHub to the account",
         "lure_repo_owner": "address on the account's commits, linked by GitHub"}
GROUPS = {"repositories": "Repositories", "pages": "Pages", "domains": "Domains", "ip-addresses": "IP addresses",
          "email-addresses": "E-mail addresses", "packages": "Packages", "file-hashes": "File hashes",
          "smart-contracts": "Smart contracts", "wallets": "Wallets"}
GROUP_OF = {"domain": "domains", "ip": "ip-addresses", "email": "email-addresses", "package": "packages", "sha256": "file-hashes",
            "contract_address": "smart-contracts", "crypto_address": "wallets"}
REPOSITORY = re.compile(r"https://github\.com/[^/?#]+/[^/?#]+/?")
LIKE_REPOSITORY = re.compile(r"github\.com/[^/\s]+/[^/\s]", re.I)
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
        owners, gone = {}, 0  # repository -> address -> evidence types of the rows that link them
        for row in (r for r in source.rows if r["type"] == "email"):
            links = row["linked_to"].split(BAR)
            listed = {x for x in links if ("url", x) in self.found and group("url", x) == "repositories"}
            kinds = set(row["evidence_types"].split(";"))
            if BASIS.keys() <= kinds:  # the row does not say which of them stands for which repository: only the weaker one is sure
                kinds.discard("lure_commit_author")
            for link in listed:
                owners.setdefault(link, {}).setdefault(row["value"], set()).update(kinds)
            # A withdrawn repository also leaves the rows of its addresses, in every file that is made from these rows.
            kept = [x for x in links if x in listed or not LIKE_REPOSITORY.search(x)]
            gone += len(links) - len(kept)
            row["linked_to"] = BAR.join(kept)
        if gone:
            print(f"{gone} links from e-mail rows to repositories that are not listed were left out")
        self.groups = {name: [] for name in GROUPS}
        for (kind, value), rows in self.found.items():
            row = {k: "; ".join(sorted({r[k] for r in rows} - {""})) for k in COLUMNS if k not in ("cases", "warning")}
            row["cases"] = "; ".join(sorted({r["case"] for r in rows}))
            row["linked_to"] = BAR.join(sorted({x for r in rows for x in r["linked_to"].split(BAR)} - {""}))
            row["recorded"] = min((r["recorded"] for r in rows if r["recorded"]), default="")
            row["warning"] = WARNING if kind == "email" else NO_DETECTION if self.unmarked(kind, rows) else ""
            name = group(kind, value)
            if name == "repositories":
                found = {address: next((text for kind, text in BASIS.items() if kind in kinds), "")
                         for address, kinds in sorted(owners.get(value, {}).items())}
                found = {address: basis for address, basis in found.items() if basis}
                row["owner_email"], row["owner_email_basis"] = BAR.join(found), BAR.join(found.values())  # in the same order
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
    def unmarked(kind, rows):
        return kind in ("domain", "ip", "url") and not any(feed.marked(r) for r in rows)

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
        """The objects Groundwork published. E-mail addresses, and hosts and links not for detection, are observables, without a pattern."""
        def moment(stamp):
            return datetime.fromtimestamp(stamp, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")

        def observable(kind, value):
            key = uuid.uuid5(OBSERVABLES, json.dumps({"value": value}, ensure_ascii=False, separators=(",", ":")))
            return {"type": kind, "spec_version": "2.1", "id": f"{kind}--{key}", "value": value}

        def note(name, groups, abstract, content, about):
            return {"type": "note", "spec_version": "2.1", "id": f"note--{uuid.uuid5(feed.NS, 'all-note|' + name)}",
                    "created": moment(self.start), "modified": moment(max(self.start, *(self.changed.get(g, 0) for g in groups))),
                    "abstract": abstract, "content": content, "object_refs": [x["id"] for x in about]}
        # An observable has no field for a remark, so each address carries the warning as a marking.
        marking = {"type": "marking-definition", "spec_version": "2.1", "id": f"marking-definition--{uuid.uuid5(feed.NS, 'all-marking|email')}",
                   "created": moment(self.start), "definition_type": "statement",
                   "definition": {"statement": f"This e-mail address {WARNING}. It is {NO_DETECTION}."}}
        objects, addresses, hosts, links = [], [], [], []
        for (kind, value), rows in self.found.items():
            if kind == "email":
                addresses.append({**observable("email-addr", value), "object_marking_refs": [marking["id"]]})
            elif self.unmarked(kind, rows) and kind == "url":
                links.append(observable("url", value))
            elif self.unmarked(kind, rows):
                hosts.append(observable("domain-name" if kind == "domain" else f"ipv{ipaddress.ip_address(value).version}-addr", value))
            else:
                item = self.feed.stix_objects[f"{kind} {value}"]
                for text in item.values():
                    safe(str(text))
                objects.append(item)
        if hosts:
            objects += hosts + [note("host", ("domains", "ip-addresses"), f"These hosts are {NO_DETECTION}",
                                     f"Hosts named in the cases as context. They are {NO_DETECTION}.", hosts)]
        if links:
            objects += links + [note("link", ("repositories", "pages"), f"These links are {NO_DETECTION}",
                                     f"Repositories and pages named in the cases as context. They are {NO_DETECTION}.", links)]
        if addresses:
            objects += [marking, *addresses, note(
                "email", ("email-addresses",), f"These e-mail addresses {WARNING}",
                "Addresses on commits that GitHub links to the owner of a lure repository. "
                f"Each one {WARNING}. They are context and {NO_DETECTION}.", addresses)]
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
                                   "to_ids": any(feed.marked(r) for r in rows), "deleted": False, "comment": safe(comment),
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
