#!/usr/bin/env python3
"""Check every entry before it is published.

    python3 check.py                          checks the entries
    python3 check.py --cases ../groundwork    also checks case links and account names
"""
import argparse
import ast
import csv
import fnmatch
import pathlib
import re
import sys
import unicodedata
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

# A rule in rules/ has to name what it looks for, so the values inside its `detection` may hold command words and program names
# such as some-tool.exe. Nothing else may.
RULE_FILE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*\.yml")
RULE_BYTES = 4096
PATTERN_LENGTH = 120
UNSEEN = re.compile(r"[^\n -~]|#|<<")    # the page shows the file itself, and the parser drops comments and merged keys
UNSEEN_TOKENS = (yaml.DirectiveToken, yaml.AnchorToken, yaml.TagToken)
PART = re.compile(r"(?:selection|filter)(?:_[a-z]{1,16}){0,3}")
FIELD = re.compile(r"(?:ScriptBlockText|Image|OriginalFileName|ParentImage|CommandLine|TargetObject|TargetFilename|Details)"
                   r"(?:\|(?:contains|startswith|endswith|all|re|i)){0,3}")
CONDITION_WORDS = {"and", "or", "not", "all", "1", "of", "them", "(", ")"}
PROGRAM = re.compile(r"[\w-]+\.exe", re.I)
DOT_IN_PATTERN = re.compile(r"\\\.|\[\\?\.\]|\((?:\?:)?\\?\.\)|\\x2e|\\u002e", re.I)
# A command word together with what it runs on, an encoded command, or a pipe into a shell.
LINE = re.compile(r"\b(?:curl|wget|irm|iwr|mshta|certutil|msiexec|bitsadmin|invoke-webrequest|invoke-restmethod)(?:\.exe)?\s+\S|"
                  r"\s-e[a-z]*\s+[a-z0-9+/=]{16}|\|\s*(?:ba|z)?sh\b", re.I)


ENTRY_FILE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*\.yaml")
ENTRY_TEXT = 1000        # characters in one text of an entry
UNFILLED = "FILL IN"     # how every open field of templates/technique.yaml starts


def folder_problems(folder):
    """Files in techniques/ that would be passed over, or that are not files of their own."""
    if folder.is_symlink():
        yield "[file] techniques/ is a link and not a folder"
        return
    for path in sorted(folder.iterdir()):
        if path.name != ".DS_Store" and (path.is_symlink() or not path.is_file() or not ENTRY_FILE.fullmatch(path.name)):
            yield f"[file] techniques/{path.name!r}: only files named like some-name.yaml belong in techniques/"


def form_problems(where, text):
    """What makes the other checks of a text useless: an open field, a hidden sign, or too much text."""
    if UNFILLED in text:
        yield f"[template] {where}: still holds the text of the template"
    elif len(text) > ENTRY_TEXT:
        yield f"[text] {where}: is longer than {ENTRY_TEXT} characters"
    elif any(c != "\n" and unicodedata.category(c)[0] == "C" or c in "\u2028\u2029" for c in text):
        yield f"[text] {where}: holds a hidden sign"


def evidence_problems(entry):
    """What an entry must rest on: a Groundwork case, or one named public report and nothing that only a case can show."""
    checks = [(slot, check) for slot, found in entry["detection"].items() for check in found]
    if len(checks) < 2:
        yield "[evidence] detection: needs at least two checks"
    if not library.from_report(entry):
        if not entry["seen_in"]:
            yield "[evidence] seen_in: needs a Groundwork case, or evidence_source: public-report"
        if entry["evidence_level"] == "reported":
            yield "[evidence] evidence_level: 'reported' is only for evidence_source: public-report"
        return
    if not entry["references"] or "title" not in entry["references"][0]:
        yield "[evidence] references: the public report comes first here, with its title and url"
    if entry["evidence_level"] != "reported":
        yield "[evidence] evidence_level: must be 'reported' for an entry based on a public report"
    if entry["seen_in"]:
        yield "[evidence] seen_in: must be empty for an entry based on a public report"
    for slot, check in checks:
        if check["status"] != "suggested" or "basis" in check:
            yield f"[evidence] detection.{slot}: a check based on a public report is 'suggested' and has no basis"
    for field in ("rules", "prevention"):    # both rest on a case
        if field in entry:
            yield f"[evidence] {field}: an entry based on a public report has no {field}"


def text_problems(where, text, config, programs=False):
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
            if programs and PROGRAM.fullmatch(m.group()):
                continue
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


def pattern_problems(where, field, text, config):
    """The checks for one value inside `detection`. A command word or a program name passes. A host does not, also with its dots
    written in the usual ways of a pattern. Other ways to hide a host in a pattern are not known here, so a person reads each rule."""
    if len(text) > PATTERN_LENGTH or "\n" in text:
        yield f"[rule] {where}: is longer than one short line"
        return
    found = [p for t in (text, DOT_IN_PATTERN.sub(".", text)) for p in text_problems(where, t, config, programs=True)]
    yield from (p for p in dict.fromkeys(found) if not p.startswith("[command]"))
    regex = "re" in field.split("|")
    if LINE.search(text):
        yield f"[command] {where}: holds a command with what it runs on"
    elif not regex and len({m.group().lower() for m in COMMAND.finditer(text)}) > 1:
        yield f"[command] {where}: holds more than one command word"
    if regex:
        try:
            re.compile(text)
        except (re.error, OverflowError, RecursionError):
            yield f"[rule] {where}: is not a pattern that can be read"


def condition_parses(condition):
    """Whether the words of a condition fit together. Each part of the rule, and each `1 of` or `all of`, counts as one name."""
    text = " ".join(re.findall(r"[()]|[^\s()]+", condition))
    text = re.sub(r"\b(?:1|all) of (?!(?:and|or|not|of|all)\b)[a-z_]+\*?(?= |$)", "x", text)
    text = re.sub(r"\b(?!(?:and|or|not|of|all|them)\b)[a-z_]+\b", "x", text)
    try:
        nodes = list(ast.walk(ast.parse(text, mode="eval")))
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    allowed = (ast.Expression, ast.BoolOp, ast.UnaryOp, ast.boolop, ast.unaryop, ast.Name, ast.expr_context)
    return all(isinstance(node, allowed) and getattr(node, "id", "x") == "x" for node in nodes)


def detection_problems(detection, config):
    parts = [name for name in detection if name != "condition"]
    for name in parts:
        where = f"detection.{name}"
        if not PART.fullmatch(str(name)):
            yield f"[rule] {where}: this name of a part is not allowed"
        groups = detection[name] if isinstance(detection[name], list) else [detection[name]]
        if not groups or not all(isinstance(group, dict) and group for group in groups):
            yield f"[rule] {where}: needs fields with values"
            continue
        for field, value in (pair for group in groups for pair in group.items()):
            if not FIELD.fullmatch(str(field)):
                yield f"[rule] {where}: field {field!r} is not allowed"
            values = value if isinstance(value, list) else [value]
            if not values or not all(isinstance(v, str) and v.strip() for v in values):
                yield f"[rule] {where}.{field}: only text is allowed as a value"
                continue
            for text in values:
                yield from pattern_problems(f"{where}.{field}", str(field), text, config)
    condition = detection.get("condition")
    if not isinstance(condition, str):
        yield "[rule] detection.condition: is missing or not text"
        return
    unknown = [word for word in re.findall(r"[()]|[^\s()]+", condition) if word not in CONDITION_WORDS
               and not (re.fullmatch(r"[a-z_]+\*?", word) and fnmatch.filter(map(str, parts), word))]
    yield from (f"[rule] detection.condition: {word!r} is not a part of this rule" for word in unknown)
    if not unknown and not condition_parses(condition):
        yield "[rule] detection.condition: does not fit together"


RULE_TEXT = 500          # characters in one text of a rule file


def rule_problems(path, config, schema, name_rx=None):
    """Everything wrong with one file in rules/, and its id."""
    if path.is_symlink() or not path.is_file() or not RULE_FILE.fullmatch(path.name):
        return ["[rule] only files named like some-name.yml belong in rules/"], None
    data = path.read_bytes()
    if len(data) > RULE_BYTES:
        return [f"[rule] is larger than {RULE_BYTES} bytes"], None
    try:
        text = data.decode("utf-8")
        if (m := UNSEEN.search(text)):
            return [f"[rule] {m.group()!r} is not allowed, and neither is a comment"], None
        if any(isinstance(token, UNSEEN_TOKENS) for token in yaml.scan(text, Loader=library.StrictLoader)):
            return ["[rule] directives, anchors and type tags are not allowed"], None
        rule = library.read_yaml(path)
    except (yaml.YAMLError, ValueError, TypeError, RecursionError) as error:
        return [f"[yaml] {type(error).__name__}: is not one plain YAML document"], None
    tags = rule.get("tags") if isinstance(rule, dict) else None
    if isinstance(tags, list) and not all(isinstance(tag, str) for tag in tags):
        return ["[schema] tags: only text is allowed"], None
    problems = [f"[schema] {m}" for m in library.validate(rule, schema["$defs"]["sigma_rule"], schema)]
    if not isinstance(rule, dict):
        return problems, None
    if rule.get("author", config["short_name"]) != config["short_name"]:
        problems.append(f"[name] author: must be {config['short_name']!r}")
    detection = rule.get("detection")
    if isinstance(detection, dict):
        problems += detection_problems(detection, config)
    tag = re.compile(schema["$defs"]["attack_tag"]["pattern"])
    for where, text in library.strings(rule):
        if re.search(r"[^\n -~]", text):
            problems.append(f"[rule] {where}: holds a hidden or foreign sign")
        if name_rx and (m := name_rx.search(text)):
            problems.append(f"[name] {where}: {m.group()!r} is an account, repository or person name")
        if len(text) > RULE_TEXT:          # before the patterns below: a long text can cost them minutes, and with them the hourly build
            problems.append(f"[rule] {where}: longer than {RULE_TEXT} characters")
            continue
        inside = where.startswith("detection.") and where != "detection.condition"
        if not inside and not (where.startswith("tags[") and tag.fullmatch(text)):    # a tag from the closed list has the shape of a host
            problems += text_problems(where, text, config)
    return problems, rule.get("id")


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
    problems, bad_rules, count = examine(root, cases)
    return problems + rule_messages(bad_rules), count


def rule_messages(bad_rules):
    return [f"rules/{name if RULE_FILE.fullmatch(name) else repr(name)}: {message}" for name, messages in bad_rules.items() for message in messages]


def examine(root, cases=None):
    """What is wrong with the library, what is wrong with single files in rules/ (file name -> messages), and the number of entries."""
    problems, bad_rules = [], {}
    try:
        problems += folder_problems(root / "techniques")
        if problems:
            return problems, {}, 0
        config, schema, entries = library.load(root)
    except (yaml.YAMLError, ValueError, OSError) as error:
        return [f"[yaml] {error}"], {}, 0
    if not entries:
        return ["[schema] no entries found"], {}, 0
    if set(library.closed_list(schema, "basis")) - {"corrections-log"} != set(config["cases"]):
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

    rules, rule_ids, used = [], {}, set()
    if (root / "rules").is_symlink():
        problems.append("[rule] rules/ is a link and not a folder")
    elif (root / "rules").is_dir():
        rules = sorted((root / "rules").iterdir())
    for path in rules:
        try:
            found, key = rule_problems(path, config, schema, name_rx)
        except Exception as error:    # the check of one rule must not hold back everything else
            found, key = [f"[rule] {type(error).__name__}: could not be checked"], None
        if found:
            bad_rules[path.name] = found
        if isinstance(key, str):
            rule_ids.setdefault(key, []).append(path.name)
    for key, same in rule_ids.items():
        for name in same if len(same) > 1 else []:
            bad_rules.setdefault(name, []).append(f"[id] {key!r} is also used by {', '.join(n for n in same if n != name)}")

    good = {}
    for path, entry in entries:
        add = lambda text: problems.append(f"{path.name}: {text}")
        shape = list(library.validate(entry, schema, schema))
        for message in shape:
            add(f"[schema] {message}")
        if not isinstance(entry, dict):
            continue
        for where, text in library.strings(entry):
            form = list(form_problems(where, text))
            for message in form or text_problems(where, text, config):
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
        for message in evidence_problems(entry):
            add(message)
        if entry["updated"] < entry["created"]:
            add("[schema] updated is earlier than created")
        for slot, checks in entry["detection"].items():
            for check in checks:
                if (check["status"] == "seen in cases") != ("basis" in check):
                    add(f"[schema] detection.{slot}: a check seen in cases needs a basis, a suggested one has none")
                for key in check.get("basis", []) if cases else []:
                    w = "CHANGELOG.md" if key == "corrections-log" else f"cases/{key}/index.md"
                    if not (cases / w).is_file():
                        add(f"[case link] {w} does not exist in {cases}")
        for key in [k for advice in entry.get("prevention", []) for k in advice["basis"]] if cases else []:
            w = "CHANGELOG.md" if key == "corrections-log" else f"cases/{key}/index.md"
            if not (cases / w).is_file():
                add(f"[case link] {w} does not exist in {cases}")
        for rule in [] if library.from_report(entry) else entry.get("rules", []):
            used.add(rule["name"])
            if library.rule_path(root, rule["name"]) not in rules:
                add(f"[rule] rules/{rule['name']}.yml does not exist")
        for seen in entry["seen_in"]:
            if seen["case"] not in config["cases"]:
                add(f"[case link] {seen['case']!r} is not a case in config.yaml")
            elif cases:
                wanted = [f"cases/{seen['case']}/index.md"] + ["CHANGELOG.md"] * (seen["source"] == "corrections-log")
                for w in wanted:
                    if not (cases / w).is_file():
                        add(f"[case link] {w} does not exist in {cases}")

    for path in rules:
        if path.stem not in used:
            bad_rules.setdefault(path.name, []).append("[rule] no entry shows this rule")
    for key, (path, entry) in good.items():
        for other in entry["related"]:
            if other == key or other not in ids:
                problems.append(f"{path.name}: [related] {other!r} is not the id of another entry")
            elif other in good and key not in good[other][1]["related"]:
                problems.append(f"{path.name}: [related] {other!r} does not point back")
    return problems, bad_rules, len(entries)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--cases", type=pathlib.Path, help="local checkout of the case repository")
    parser.add_argument("--root", type=pathlib.Path, default=library.ROOT, help=argparse.SUPPRESS)
    args = parser.parse_args()
    problems, count = run(args.root, args.cases)
    for problem in problems:
        print(problem)
    if not args.cases:
        print("Note: case links and account names were not checked. Give --cases to check them.")
    print(f"{count} entries, {len(problems)} problem(s)")
    if problems:
        print("CONTRIBUTING.md explains the rules.")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
