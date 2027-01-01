"""The feeds of all indicators together: each indicator once, by type and not by case."""
import csv
import hashlib
import io
import ipaddress
import json
import re
import uuid

import feed
from feed import BAR, NO_DETECTION, WARNING, safe

COLUMNS = ["type", "value", "role", "cases", "scopes", "evidence_types", "recorded", "linked_to", "source", "details", "description", "warning"]
OWNER = ["owner_email", "owner_email_basis", "owner_email_warning"]  # only in the list of repositories
# The kinds of e-mail rows that name the owner of a repository, and why. Any other kind does not fill owner_email.
# The first one that fits counts.
BASIS = {"lure_commit_author": "commit author, linked by GitHub to the account",
         "lure_repo_owner": "address on the account's commits, linked by GitHub"}
GROUPS = {"repositories": "Repositories", "pages": "Pages", "domains": "Domains", "ip-addresses": "IP addresses",
          "email-addresses": "E-mail addresses", "packages": "Packages", "file-hashes": "File hashes",
          "smart-contracts": "Smart contracts", "wallets": "Wallets", "autonomous-systems": "Autonomous systems",
          "publisher-accounts": "Publisher accounts"}
GROUP_OF = {"domain": "domains", "ip": "ip-addresses", "email": "email-addresses", "package": "packages", "sha256": "file-hashes",
            "contract_address": "smart-contracts", "crypto_address": "wallets", "asn": "autonomous-systems", "publisher_account": "publisher-accounts"}
NOTE = f"Some repositories may belong to victims. An e-mail address here is {WARNING}, as its warning field says."
REPOSITORY = re.compile(r"https://github\.com/[^/?#]+/[^/?#]+/?")
NOTES = {"email": "email", "domain": "host", "ip": "host", "url": "link"}  # the note about an observable in the STIX file
OBSERVABLES = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")  # the namespace STIX 2.1 sets for the ids of observables


def group(kind, value):
    if kind == "url":
        return "repositories" if REPOSITORY.fullmatch(value) else "pages"
    return GROUP_OF[kind]


def observable(kind, value):
    """An e-mail address, or a host or link that is not for detection. STIX gives it an id made from its value."""
    if kind == "ip":
        kind = f"ipv{ipaddress.ip_address(value).version}-addr"
    kind = {"email": "email-addr", "domain": "domain-name"}.get(kind, kind)
    key = uuid.uuid5(OBSERVABLES, json.dumps({"value": value}, ensure_ascii=False, separators=(",", ":")))
    return {"type": kind, "spec_version": "2.1", "id": f"{kind}--{key}", "value": value}


class Master:
    def __init__(self, source):
        self.feed = source
        self.found = {}  # (type, value) -> its rows in the cases
        for row in source.rows:
            self.found.setdefault((row["type"], row["value"]), []).append(row)
        self.found = dict(sorted(self.found.items()))

    def sent(self):
        """key -> what the feeds of all indicators send, without its time. The STIX indicators are those of feed.py."""
        out, notes = {}, {}
        for (kind, value), rows in self.found.items():
            comment, warning = feed.sentences(rows), feed.warning(rows)
            comment += f" {warning.capitalize()}." if warning and warning not in comment else ""
            key = feed.key_of("all-attribute", kind, value)
            out["all", group(kind, value), key] = self.feed.attribute(key, rows, f"{comment} {feed.cases_of(rows)}.")
            if kind in NOTES and not any(feed.in_stix(r) for r in rows):
                notes.setdefault(NOTES[kind], []).append(observable(kind, value)["id"])
        return out | {("note", name): ids for name, ids in notes.items()}

    def check(self):
        """Make the tables, and stop at a cell that must not be sent."""
        owners = {}  # repository -> address -> evidence types of the rows that link them
        for row in (r for r in self.feed.rows if r["type"] == "email"):
            links = row["linked_to"].split(BAR)
            listed = {x for x in links if ("url", x) in self.found and group("url", x) == "repositories"}
            kinds = feed.evidence(row)
            if BASIS.keys() <= kinds:  # the row does not say which of them stands for which repository: only the weaker one is sure
                kinds.discard("lure_commit_author")
            for link in listed:
                owners.setdefault(link, {}).setdefault(row["value"], set()).update(kinds)
        self.groups = {name: [] for name in GROUPS}
        for (kind, value), rows in self.found.items():
            row = {k: "; ".join(sorted({r[k] for r in rows} - {""})) for k in COLUMNS if k not in ("cases", "warning")}
            row["cases"] = "; ".join(sorted({r["case"] for r in rows}))
            row["linked_to"] = BAR.join(sorted({x for r in rows for x in r["linked_to"].split(BAR)} - {""}, key=lambda x: (feed.runs(x), x)))
            row["recorded"] = min((r["recorded"] for r in rows if r["recorded"]), default="")
            row["warning"] = feed.warning(rows)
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

    @staticmethod
    def table(rows, columns):
        out = io.StringIO()
        writer = csv.DictWriter(out, columns, lineterminator="\n", extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
        return out.getvalue()

    def csv(self):
        return self.table(sorted((r for rows in self.groups.values() for r in rows), key=lambda r: (r["type"], r["value"])), COLUMNS)

    def json(self):
        """The rows of the CSV, in the same order, with the cases and the links as lists."""
        rows = sorted((r for rows in self.groups.values() for r in rows), key=lambda r: (r["type"], r["value"]))
        split = {"cases": "; ", "linked_to": BAR}
        rows = [{k: (r[k].split(split[k]) if r[k] else []) if k in split else r[k] for k in COLUMNS} for r in rows]
        return json.dumps({"note": NOTE, "count": len(rows), "indicators": rows}, indent=1, ensure_ascii=False) + "\n"

    def by_type(self):
        """name of the type -> CSV"""
        return {name: self.table(rows, COLUMNS + OWNER if name == "repositories" else COLUMNS) for name, rows in self.groups.items()}

    def by_case(self):
        """name of the case -> CSV of everything that it lists. What a cell says comes from all cases together, as in the other files."""
        rows = sorted((r for rows in self.groups.values() for r in rows), key=lambda r: (r["type"], r["value"]))
        return {case: self.table(found, COLUMNS) for case in sorted(self.feed.titles) if (found := [r for r in rows if case in r["cases"].split("; ")])}

    def stix(self, history):
        """The indicators, as in feed.py. E-mail addresses, and hosts and links not for detection, are observables, without a pattern."""
        first = feed.moment(history.feed_start)

        def note(name, abstract, content, about):
            return {"type": "note", "spec_version": "2.1", "id": f"note--{feed.key_of('all-note', name)}",
                    "created": first, "modified": feed.moment(history.time("note", name)),
                    "abstract": abstract, "content": content, "object_refs": [x["id"] for x in about]}
        # An observable has no field for a remark, so each address carries the warning as a marking.
        marking = {"type": "marking-definition", "spec_version": "2.1", "id": f"marking-definition--{feed.key_of('all-marking', 'email')}",
                   "created": first, "definition_type": "statement",
                   "definition": {"statement": f"This e-mail address is {WARNING}. It is {NO_DETECTION}."}}
        objects, about = [], {"email": [], "host": [], "link": []}
        for (kind, value), rows in self.found.items():
            if any(feed.in_stix(r) for r in rows):
                item = history.indicator(self.feed.stix_objects[f"{kind} {value}"]["id"])
                for text in item.values():
                    safe(str(text))
                objects.append(item)
            elif kind in NOTES:
                about[NOTES[kind]].append(observable(kind, value))
        hosts, links = about["host"], about["link"]
        addresses = [{**x, "object_marking_refs": [marking["id"]]} for x in about["email"]]
        if hosts:
            objects += hosts + [note("host", f"These hosts are {NO_DETECTION}",
                                     f"Hosts named in the cases as context. They are {NO_DETECTION}.", hosts)]
        if links:
            objects += links + [note("link", f"These links are {NO_DETECTION}",
                                     f"Repositories and pages named in the cases as context. They are {NO_DETECTION}.", links)]
        if addresses:
            objects += [marking, *addresses, note(
                "email", "These e-mail addresses are probably throwaway accounts",
                "Addresses on commits that GitHub links to the owner of a lure repository. "
                f"Each one is {WARNING}. They are context and {NO_DETECTION}.", addresses)]
        objects += [x for x in history.revoked() if x["type"] == "indicator"]  # the reports are only in the file of feed.py
        digest = hashlib.sha256(json.dumps(objects, sort_keys=True).encode()).hexdigest()
        return feed.dump({"type": "bundle", "id": f"bundle--{uuid.uuid5(feed.NS, 'all|' + digest)}", "objects": objects})

    def misp(self, history):
        """The MISP feed with one event per type of indicator."""
        events = []
        for name in sorted(history.events("all")):
            attributes = history.attributes("all", name)
            events.append((feed.key_of("all-event", name), f"Groundwork, all cases: {GROUPS[name]}", feed.newest_day(attributes), attributes))
        return feed.misp_files(events)
