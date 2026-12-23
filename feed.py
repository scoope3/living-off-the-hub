"""The indicator feed on the website, made from a local checkout of the Groundwork case repository.

One current list, in the forms that tools subscribe to: a MISP feed, a STIX 2.1 bundle, CSV and a plain host list.
Anything that does not have the expected form stops the build, so the last good website stays up.
"""
import csv
import functools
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

# When this code last changed what we send for the same cases: a sentence, a pattern or a mark. Raise it by hand with such a change, just
# before the push. It must be later than any time the live feeds have sent, or MISP ignores the change (format_time.py checks that), and
# not in the future, or it hides the next change of a case.
FORMAT_TIME = "2026-12-23T03:00:00.000Z"
NS = uuid.uuid5(uuid.NAMESPACE_URL, "https://scoope3.github.io/living-off-the-hub/")
STIX_ID = re.compile(r"indicator--[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
COLUMNS = ["type", "value", "role", "case", "scopes", "evidence_types", "recorded", "linked_to", "source", "details", "description"]
TYPES = {"url": "Repository or page", "domain": "Domain", "ip": "IP address", "package": "Package",
         "contract_address": "Smart contract", "crypto_address": "Wallet", "sha256": "File hash", "email": "E-mail",
         "asn": "Autonomous system", "publisher_account": "Publisher account"}
WARNING = "may belong to a victim"
NO_DETECTION = "not for detection"
BAR = " | "  # between several links, addresses or descriptions in one cell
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


def moment(stamp):
    return datetime.fromtimestamp(stamp, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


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


def safe(text, address=False, package=False):
    """The checks of a cell on finished text, because joined cells and copied objects are new text."""
    if any(unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp") for c in text):
        raise ValueError("a cell of the full list holds a control character")
    if not package and unicodedata.normalize("NFKC", text).lstrip()[:1] in tuple("=+-@"):
        raise ValueError("a cell of the full list could run in a spreadsheet")
    if not address and MAIL.search(text):
        raise ValueError("a cell of the full list holds an e-mail address in the wrong place")
    return text


# What a description says about our own work, and what a subscriber reads there.
WORDS = (("Reported in a third-party publication; not verified here", "Command-and-control host reported in a third-party publication"),
         ("Package in a public package registry that was found to be malicious by reading its code", "Malicious package in a public package registry"),
         ("GitHub repository accepted as a lure", "GitHub repository recorded as a lure"),
         ("; its role is inferred", ""), (", which was not checked", ""), ("; not verified here", ""))


@functools.lru_cache(maxsize=None)
def sentence(kind, role, description, linked_to):
    """A row in plain words, with the names of the hosts where the row points to its cell linked_to."""
    *more, last = linked_to.split(BAR)
    names = f"{', '.join(more)} and {last}" if more else last
    if kind == "sha256":
        text = ("File" if role in ("", "file") else f"File ({role})") + (f" served by {names}" if names else " named in the case")
    else:
        text = description or role or f"{TYPES[kind]} named in the case"
    for ours, plain_words in WORDS:
        text = text.replace(ours, plain_words)
    if not names:  # the host was withdrawn
        text = re.sub(r"\bthe ([\w-]+(?: [\w-]+)?) in linked_to", r"a \1", text)
    text = text.replace(" in linked_to", f" {names}" if names else "").replace("linked_to", names or "another indicator")
    return " ".join(f"{part[:1].upper()}{part[1:].rstrip('.')}." for part in text.split(BAR) if part)


def sentences(rows):
    """The sentence of each row, once."""
    return " ".join(dict.fromkeys(sentence(r["type"], r["role"], r["description"], r["linked_to"]) for r in rows))


def cases_of(rows):
    return f'Cases: {"; ".join(sorted({r["case"] for r in rows}))}'


def package_fields(row):
    """The pattern of a package with its registry, because other registries can hold an honest package of that name."""
    def quoted(text):
        return "'" + text.replace("\\", "\\\\").replace("'", "\\'") + "'"
    if ":" not in row["value"]:
        return {}
    registry, name = row["value"].split(":", 1)
    fields = {"pattern": f"[software:name = {quoted(name)} AND software:x_registry = {quoted(registry)}]"}
    if m := re.search(r"(?:^|; )public_record=(MAL-[0-9]{4}-[0-9]+)(?:;|$)", row["details"]):
        fields["external_references"] = [{"source_name": "OSV", "external_id": m[1], "url": f"https://osv.dev/vulnerability/{m[1]}"}]
    return fields


@functools.lru_cache(maxsize=None)
def key_of(*parts):
    return str(uuid.uuid5(NS, "|".join(parts)))


def parse(path, data):
    """A file of the case repository. The result is used for many states of it, so it must not be changed."""
    text = data.decode("utf-8")
    if path.endswith(".md"):
        return text.split("\n", 1)[0]
    if path.endswith(".csv"):
        return list(csv.DictReader(io.StringIO(text, newline="")))
    if path.endswith(".misp.json"):
        return {(item["type"], item["value"]): item for item in json.loads(text)["Event"]["Attribute"]}
    # The first day file has ids that no STIX tool accepts.
    return {item["name"]: item if STIX_ID.fullmatch(item["id"]) else {**item, "id": f"indicator--{uuid.uuid5(NS, item['id'])}"}
            for item in json.loads(text)["objects"]}


def misp_files(events):
    """path -> text of a MISP feed: manifest.json, hashes.csv and the events, given as (uuid, info, day, attributes)."""
    files, manifest, hashes = {}, {}, []
    org = {"name": "Groundwork", "uuid": key_of("org")}
    for key, info, day, attributes in events:
        stamp = max((a["timestamp"] for a in attributes), key=int)
        meta = {"info": info, "date": day, "analysis": "2", "threat_level_id": "2", "timestamp": stamp,
                "Orgc": org, "Tag": [{"name": "tlp:clear", "colour": "#ffffff"}]}
        manifest[key] = meta
        for a in attributes:
            safe(a["comment"])
        files[f"{key}.json"] = dump({"Event": {**meta, "uuid": key, "published": True, "publish_timestamp": stamp, "Attribute": attributes}})
        hashes += [f'{hashlib.md5(a["value"].encode(), usedforsecurity=False).hexdigest()},{key}'
                   for a in attributes if a["type"] != "link" and not a["deleted"]]
    files["manifest.json"] = dump(manifest)
    files["hashes.csv"] = "".join(f"{h}\n" for h in hashes)
    return files


class Feed:
    """What the cases say in one state of their repository, given as path -> content from parse()."""
    def __init__(self, files):
        self.rows, self.titles, self.strange, self.dropped = [], {}, Counter(), 0
        for path in sorted((p for p in files if p.endswith("/indicators.csv")), key=lambda p: p.split("/")):
            case = path.split("/")[1]
            title = files[f"cases/{case}/index.md"]
            if not re.fullmatch(r"[a-z0-9-]+", case) or not title.startswith("# "):
                raise ValueError(f"unexpected case folder: {case!r}")
            self.titles[case] = title[2:].strip()
            known = set()
            for row in files[path]:
                if row["type"] in TYPES:
                    self.rows.append({k: case if k == "case" else row[k] for k in COLUMNS})
                    known.add((row["type"], row["value"]))
                else:  # left out and not a stop, so that what was withdrawn still leaves the feeds
                    self.strange[plain(row["type"])] += 1
            for row in files.get(f"cases/{case}/files.csv", ()):
                if ("sha256", row["sha256"]) not in known:
                    self.rows.append({**dict.fromkeys(COLUMNS, ""), "type": "sha256", "value": row["sha256"], "case": case,
                                      "role": row["kind"] or "file", "linked_to": row["delivered_by"], "source": row["source"],
                                      "evidence_types": "file_hash", "description": "File named in the case"})
        if any(cell is None for row in self.rows for cell in row.values()):
            raise ValueError("a row of a case is not complete")
        # What was withdrawn also leaves the cells of other rows that point to it.
        listed = {r["value"] for r in self.rows}
        for row in self.rows:
            links = row["linked_to"].split(BAR)
            kept = [x for x in links if x in listed or not x]
            self.dropped += len(links) - len(kept)
            row["linked_to"] = BAR.join(kept)
        self.stix_objects, self.misp_attributes = {}, {}
        for path in sorted(files):
            if path.endswith(".stix2.json"):
                self.stix_objects.update(files[path])
            elif path.endswith(".misp.json"):
                self.misp_attributes.update(files[path])
        self.count = len({(r["type"], r["value"]) for r in self.rows})

    def check(self):
        """Stop at a row that must not be sent, and tell the build log what was left out."""
        for name, count in sorted(self.strange.items()):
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
        if self.dropped:
            print(f"{self.dropped} links to something that no case lists were left out")

    def published(self, row):
        """Type and category of the attribute Groundwork published for a row."""
        old = self.misp_attributes[MISP_TYPES.get(row["type"], row["type"]), row["value"]]
        # The day files call every account a GitHub user, also one of a package registry.
        return ("other", "Other") if row["type"] == "publisher_account" else (old["type"], old["category"])

    def attribute(self, key, rows, comment):
        """The MISP attribute of an indicator, without its time."""
        kind, category = self.published(rows[0])
        return {"uuid": key, "type": kind, "category": category, "value": rows[0]["value"], "to_ids": any(marked(r) for r in rows),
                "deleted": False,  # said aloud, so that one that came back is live again in MISP
                "comment": comment, "distribution": "5"}

    def indicator(self, rows):
        """The STIX object of an indicator, without its id for the feed and the time of its last change."""
        rows = [r for r in rows if in_stix(r)]
        item = {**self.stix_objects[f'{rows[0]["type"]} {rows[0]["value"]}'], "description": f"{sentences(rows)} {cases_of(rows)}."}
        if "malicious-activity" not in item["labels"]:  # first published as context
            item["labels"] = ["malicious-activity", *item["labels"]]
        return {**item, **package_fields(rows[-1])} if rows[0]["type"] == "package" else item

    def sent(self):
        """key -> what the feeds send, without its time. The same content is what history.py compares."""
        out, found, cases = {}, {}, {}
        for row in self.rows:
            found.setdefault((row["type"], row["value"]), []).append(row)
            cases.setdefault(row["case"], {}).setdefault((row["type"], row["value"]), []).append(row)
        items = {pair: self.indicator(rows) for pair, rows in found.items() if any(in_stix(r) for r in rows)}
        out.update({("stix", item["id"]): item for item in items.values()})
        for case, title in self.titles.items():
            pairs = cases.get(case, {})
            day = min((r["recorded"] for rows in pairs.values() for r in rows if r["recorded"]), default="")
            out["link", case] = (title, day)
            for pair, rows in pairs.items():
                key = key_of("attribute", case, *pair)
                out["misp", case, key] = self.attribute(key, rows, sentences(rows))
            if refs := sorted({items[pair]["id"] for pair, rows in pairs.items() if any(in_stix(r) for r in rows)}):
                out["report", case] = (title, refs)
        return out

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

    def stix(self, case_url, history):
        """The indicators that are current and malicious, those that were withdrawn, and a report per case."""
        objects, reports = {}, []
        for case in self.titles:
            if ("report", case) not in history.sent:
                continue
            title, refs = history.sent["report", case]
            objects.update({i: history.indicator(i) for i in refs})
            first = moment(history.created(case))
            reports.append({"type": "report", "spec_version": "2.1", "id": f"report--{key_of('report', case)}",
                            "created": first, "modified": moment(history.time("report", case)), "name": title, "report_types": ["indicator"],
                            "published": first, "object_refs": sorted(objects[i]["id"] for i in refs),
                            "external_references": [{"source_name": "Groundwork", "url": case_url(case, "case-page")}]})
        body = reports + list(objects.values()) + history.revoked()
        digest = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
        return dump({"type": "bundle", "id": f"bundle--{uuid.uuid5(NS, digest)}", "objects": body})

    def misp(self, case_url, history):
        """The MISP feed with one event per case."""
        events = []
        for case, title in self.titles.items():
            _, day = history.sent["link", case]
            link = {"uuid": key_of("link", case), "type": "link", "category": "External analysis", "value": case_url(case, "case-page"), "to_ids": False,
                    "deleted": False, "comment": "Case page", "distribution": "5", "timestamp": str(history.time("link", case))}
            events.append((key_of("event", case), f"Groundwork: {title}", day or moment(history.created(case))[:10],
                           [link, *history.attributes("misp", case)]))
        for case in sorted(history.events("misp") - self.titles.keys()):
            gone = history.attributes("misp", case)
            events.append((key_of("event", case), "Groundwork: withdrawn case", moment(max(int(a["timestamp"]) for a in gone))[:10], gone))
        return misp_files(events)
