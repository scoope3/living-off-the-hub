#!/usr/bin/env python3
"""Check every entry before it is published.

    python3 check.py                          checks the entries and that docs/ is up to date
    python3 check.py --cases ../groundwork    also checks case links and account names
"""
import argparse
import csv
import pathlib
import re
import sys
from urllib.parse import urlsplit

import yaml

import library

URL_FIELDS = re.compile(r"^(references\[\d+\]|earliest_public_report)\.url$")
SCHEME = re.compile(r"\b[a-z][a-z0-9+.-]*://|\bwww\.", re.I)
DOMAIN = re.compile(r"(?<![\w\[\]@-])(?:[a-z0-9-]+\.)+[a-z]{2,24}(?![\w\[-])", re.I)
IP = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
EMAIL = re.compile(r"[\w.+-]+\s*(?:@|\[at\]|\(at\))\s*[\w-]+(?:\[?\.\]?[\w-]+)+", re.I)
WALLET = re.compile(r"\b(?:0x[0-9a-f]{40}|bc1[02-9ac-hj-np-z]{20,}|(?i:ltc1)[02-9a-z]{20,})\b|"
                    r"(?<!\w)(?=[A-Za-z]*\d)[1-9A-HJ-NP-Za-km-z]{26,44}(?!\w)", re.I)
HANDLE = re.compile(r"(?<![\w/])@[A-Za-z0-9][\w-]*")
OWNER_REPO = re.compile(r"\bgithub(?:\[?\.\]?)com/|(?<![\w/])[\w.-]*[\d_-][\w.-]*/[\w.-]+|(?<![\w/])[\w.-]+/[\w.-]*[\d_-][\w.-]*")
COMMAND = re.compile(
    r"\biex\b|\birm\b|\biwr\b|\bgcm\b|\bi\*x\b|invoke-(?:expression|webrequest|restmethod)|downloadstring|frombase64string|"
    r"\bpowershell(?:\.exe)?\s+-\w|\bpwsh\s+-\w|\b(?:curl|wget)\s+(?:-|h\w\wps?:|[\w-]+\[?\.)|\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|"
    r"\b(?:bash|sh|zsh)\s+-c\b|\bmshta\b|\bmsiexec\b|\bcertutil\b|\bbitsadmin\b|\bosascript\b|\bcmd(?:\.exe)?\s+/c|"
    r"\bbase64\s+-|\b(?:pip3?|npm|pnpm|yarn)\s+(?:install|add|i)\s+\S+|\b(?:npx|uvx|pipx)\s+\S+|\bgit\s+clone\s+\S+", re.I)
WORDING = [
    (re.compile(r"\b(?:novel|first|firstly|discover(?:ed|y|s)?)\b", re.I), "a word this library does not use"),
    (re.compile("[\u2013\u2014]"), "a long dash"),
    (re.compile("[\u2600-\u27bf\ufe0f\U0001f000-\U0001faff]"), "an emoji"),
    (re.compile(r"\.(?:md|csv):\d+"), "a line number, which belongs in the private notes"),
]


def text_problems(where, text, config):
    if URL_FIELDS.match(where):
        host = urlsplit(text).hostname or ""
        if host not in config["allowed_link_hosts"]:
            yield f"[live address] {where}: {host!r} is not in allowed_link_hosts"
        return
    if SCHEME.search(text):
        yield f"[live address] {where}: holds a web address"
    for word in config["not_an_address"]:
        text = text.replace(word, "")
    for rx in (DOMAIN, IP):
        for m in rx.finditer(text):
            yield f"[live address] {where}: {m.group()!r} is not defanged"
    if EMAIL.search(text):
        yield f"[e-mail] {where}: holds an e-mail address"
    if WALLET.search(text):
        yield f"[wallet] {where}: holds something shaped like a wallet address"
    if HANDLE.search(text) or OWNER_REPO.search(text):
        yield f"[name] {where}: holds something shaped like an account or repository name"
    if (m := COMMAND.search(text)):
        yield f"[command] {where}: {m.group()!r} looks like a command somebody could run"
    for rx, what in WORDING:
        if (m := rx.search(text)):
            yield f"[wording] {where}: {m.group()!r} is {what}"


def case_names(cases):
    """Owner and repository names, and e-mail addresses, listed in the indicator files of the cases."""
    names = set()
    for path in sorted((cases / "cases").glob("*/indicators.csv")):
        with path.open(encoding="utf-8", newline="") as f:
            for row in csv.DictReader(f):
                if (m := re.search(r"github\.com/([^/\s]+)(?:/([^/\s?#]+))?", row["value"])):
                    names.update(n for n in m.groups() if n)
                elif row["type"] == "email":
                    names.add(row["value"])
    return names


def run(root, cases=None):
    problems = []
    try:
        config, schema, entries = library.load(root)
    except (yaml.YAMLError, ValueError, OSError) as error:
        return [f"[yaml] {error}"], 0
    if not entries:
        return ["[schema] no entries found"], 0
    if set(library.closed_list(schema, "basis")) - {"corrections-log", "method"} != set(config["cases"]):
        problems.append("[schema] the cases in config.yaml and schema.json differ")

    names, ids = set(), {}
    notes = root / "internal" / "names.txt"
    if notes.is_file():
        names.update(notes.read_text(encoding="utf-8").split())
    if cases:
        found = case_names(cases)
        if not found:
            problems.append(f"[case link] no indicator files found under {cases}")
        names |= found
    name_rx = re.compile(r"(?<![\w-])(?:" + "|".join(map(re.escape, sorted(names))) + r")(?![\w-])", re.I) if names else None

    good = {}
    for path, entry in entries:
        add = lambda text: problems.append(f"{path.name}: {text}")
        shape = list(library.validate(entry, schema, schema))
        for message in shape:
            add(f"[schema] {message}")
        if not isinstance(entry, dict):
            continue
        for where, text in library.strings(entry):
            for message in text_problems(where, text, config):
                add(message)
            if name_rx and (m := name_rx.search(text)):
                add(f"[name] {where}: {m.group()!r} is an account, repository or person name")
        if shape:
            continue
        if entry["id"] in ids:
            add(f"[id] {entry['id']!r} is also used by {ids[entry['id']]}")
        ids[entry["id"]] = path.name
        good[entry["id"]] = (path, entry)
        if path.stem != entry["id"]:
            add(f"[id] the file name and the id {entry['id']!r} differ")
        if entry["updated"] < entry["created"]:
            add("[schema] updated is earlier than created")
        for slot, checks in entry["detection"].items():
            for check in checks:
                if (check["status"] == "used in cases") != ("basis" in check):
                    add(f"[schema] detection.{slot}: a check used in cases needs a basis, a suggested one has none")
                for key in check.get("basis", []) if cases else []:
                    w = {"corrections-log": "CHANGELOG.md", "method": "METHOD.md"}.get(key, f"cases/{key}/index.md")
                    if not (cases / w).is_file():
                        add(f"[case link] {w} does not exist in {cases}")
        for seen in entry["seen_in"]:
            if seen["case"] not in config["cases"]:
                add(f"[case link] {seen['case']!r} is not a case in config.yaml")
            elif cases:
                wanted = [f"cases/{seen['case']}/index.md"] + ["CHANGELOG.md"] * (seen["source"] == "corrections-log")
                for w in wanted:
                    if not (cases / w).is_file():
                        add(f"[case link] {w} does not exist in {cases}")

    for key, (path, entry) in good.items():
        for other in entry["related"]:
            if other == key or other not in ids:
                problems.append(f"{path.name}: [related] {other!r} is not the id of another entry")
            elif other in good and key not in good[other][1]["related"]:
                problems.append(f"{path.name}: [related] {other!r} does not point back")
    return problems, len(entries)


def stale_site(root):
    import build
    have = {p.relative_to(root / "docs").as_posix(): p.read_bytes()
            for p in (root / "docs").rglob("*") if p.is_file() and p.name != ".DS_Store"}
    return [] if have == build.render(root) else ["[site] docs/ does not match the entries. Run build.py."]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--cases", type=pathlib.Path, help="local checkout of the case repository")
    parser.add_argument("--root", type=pathlib.Path, default=library.ROOT, help=argparse.SUPPRESS)
    parser.add_argument("--skip-site", action="store_true", help="do not compare docs/ with the entries")
    args = parser.parse_args()
    problems, count = run(args.root, args.cases)
    if not problems and not args.skip_site:
        problems += stale_site(args.root)
    for problem in problems:
        print(problem)
    if not args.cases:
        print("Note: case links and account names were not checked. Give --cases to check them.")
    print(f"{count} entries, {len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
