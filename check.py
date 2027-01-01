#!/usr/bin/env python3
"""Check every entry before it is published.

    python3 check.py                          checks the entries
    python3 check.py --cases ../groundwork    also checks case links and account names
    python3 check.py --pull-request           also checks the samples of the rules and the template
    python3 check.py --left-out               says only whether the website would be built without some file

The website build only warns about `related` in one direction, about the name of a repository from the cases, and about an owner whose name a file
held before the cases did. Here all of them are problems.
"""
import argparse
import ast
import csv
import datetime
import fnmatch
import functools
import io
import pathlib
import re
import sys
import typing
from urllib.parse import urlsplit

import yaml

import feed
import library
import patterns

URL_FIELDS = re.compile(r"^(?:(?:references\[\d+\]|earliest_public_report)\.url|detection\.[a-z_]+\[\d+\]\.source)$")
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

# What the pages show says what happens. Who reported it stands under the related reports, and what is not known stands in `limits`.
SHOWN = re.compile(r"summary|what_the_visitor_sees|(?:how_it_works|variants|report_to)\[\d+\]|seen_in\[\d+\]\.shows|"
                   r"for_visitors\.(?:what_to_do|response)\[\d+\]|prevention\[\d+\]\.advice")
CAVEAT = re.compile(r"\b(?:reports?|reported|writes|wrote|notes|says|adds|states) (?:that|on \d)|\b(?:is|are) not known\b|\bnot say\b|"
                    r"\b(?:for that reason|on this sign) alone\b|\bthat were (?:looked up|followed|read)\b|\b[Tt]he cases? (?:did|does|do|linked)\b|"
                    r"\bas [A-Z]\w+(?: \w+)? (?:advises|reports|recommends|notes)\b")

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


# An artifact names files, keys and paths, so its log, field and value may hold what looks like a host or a repository elsewhere.
ARTIFACT_TEXT = re.compile(r"detection\.[a-z_]+\[\d+\]\.(?:log|field|value)")
# Endings of files that are not the ending of any host. zip and py are one too, so such a name passes only at the end of a path, and no name passes
# directly after a star. Whether the end of a path is a file and no host is for the person who reads the row.
FILE_ENDING = r"(?:exe|dll|msi|js|mjs|php|json|xml|txt|pid|bak|tar|gz)"
NAME_END = r"(?=[\s,;)*]|[.:](?:\s|$)|$)"    # no port, path or further part of a host behind the name
FILE_NAME = re.compile(rf"(?<![\w.*-])\.?[\w-]+(?:\.{FILE_ENDING})+{NAME_END}|(?<=[\w*][\\/])[\w-]+\.(?:zip|py){NAME_END}|(?<![\w./*-])README\.md{NAME_END}", re.I)
# Keys of the GitHub API, a workflow file or a package record, and actions of an audit log. Only these whole names pass. A new one goes into this
# list in the same change as its row, so that a reviewer sees it.
KEY_NAMES = """commit.author.name commit.message commit.verification.verified events.eventAction files.filename files.patch files.status git.push
    github.event.pull_request.head.sha github.event.pull_request.title head.ref oauth_authorization.create object.sha org.rename parent.full_name
    project-status.status repo.access repo.add_member repo.create repo.rename scripts.install scripts.postinstall scripts.preinstall steps.run
    steps.with.ref sys.stdin.buffer.read() task.allowAutomaticTasks tasks.command time.created workflows.created_workflow_run""".split()
KEY_NAME = re.compile(rf"(?<![^\s,;(])(?:{'|'.join(map(re.escape, KEY_NAMES))}){NAME_END}")


ENTRY_FILE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*\.yaml")
ENTRY_TEXT = 1000        # characters in one text of an entry
UNFILLED = "FILL IN"     # how every open field of templates/technique.yaml starts


ENTRY_BYTES = 32768
FOREIGN = re.compile("[^\n -~\u201c\u201d\u2013\u2014]")    # plain ASCII and two quotation marks may stay; WORDING names a long dash
# Names of lure repositories that are also words of the entries. Next to an owner such a name is still refused.
COMMON_NAMES = set("""account accounts android app apps client code demo docs documentation download downloads example file files free game games git
    github gitlab index installer link links linux macos main node package packages page pages program programs project python readme release releases
    repo repository script scripts server setup site software test tests tool tools web website windows""".split())


DAY = 86400      # seconds
LEFT_OUT = 3     # the exit code of --left-out when an entry or a rule is left out; the workflow knows it


class Warned(str):
    """A problem that the website build only warns about."""


class Crashed(str):
    """A file that could not be checked, because the check itself failed."""


def name_problems(where, text, name_rx, listed=None, path=None):
    """A name from the private notes, or from the cases."""
    said = lambda name: f"[name] {where}: {name!r} is an account, repository or person name"
    if name_rx and (m := name_rx.search(text)):
        yield said(m.group())
    elif listed:
        owners = dict.fromkeys(listed.owner_rx.findall(text)) if listed.owner_rx else {}
        if new := [name for name in owners if not listed.held_before(path, name)]:
            yield said(new[0])
        elif found := [*owners, *(listed.repository_rx.findall(text) if listed.repository_rx else [])]:
            yield Warned(said(found[0]))


def form_problems(where, text):
    """What makes the other checks of a text useless: an open field, a foreign sign, or too much text."""
    if UNFILLED in text:
        yield f"[template] {where}: still holds the text of the template"
    elif len(text) > ENTRY_TEXT:
        yield f"[text] {where}: is longer than {ENTRY_TEXT} characters"
    elif (m := FOREIGN.search(text)):
        yield f"[text] {where}: holds the hidden or foreign sign {ascii(m.group())}"


def evidence_problems(entry):
    """What an entry must rest on: a Groundwork case, or one named public report and nothing that only a case can show."""
    artifacts = [(slot, artifact) for slot, found in entry["detection"].items() for artifact in found]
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
    for slot, artifact in artifacts:
        if artifact["status"] != "reported" or "basis" in artifact:
            yield f"[evidence] detection.{slot}: an artifact based on a public report is 'reported' and has no basis"
    for field in ("rules", "prevention"):    # both rest on a case
        if field in entry:
            yield f"[evidence] {field}: an entry based on a public report has no {field}"


def text_problems(where, text, config, programs=False):
    if URL_FIELDS.match(where):
        try:
            host = urlsplit(text).hostname or ""
        except ValueError:
            yield f"[live address] {where}: is not a web address that can be read"
            return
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


def artifact_text_problems(where, text, config):
    """The checks for the log, the field or the value of an artifact: those of every text, except that the name of a file and a key of the list
    above pass. A host is written with [.] here too, and a command is described. A person reads each artifact, as each rule."""
    if "\n" in text:
        yield f"[detection] {where}: is longer than one line"
        return
    found = text_problems(where, KEY_NAME.sub(" ", FILE_NAME.sub(" ", text)), config)
    yield from (p for p in dict.fromkeys(found) if not p.startswith("[command]") and "shaped like an account" not in p)
    if HANDLE.search(text) or OWNER_REPO.search(text):
        yield f"[name] {where}: holds something shaped like an account or repository name"
    if (m := COMMAND.search(text) or LINE.search(text)):
        yield f"[command] {where}: {m.group()!r} looks like a command somebody could run"


def artifact_problems(entry):
    """How each artifact fits the entry: a case of its sightings, or one of its reports."""
    seen = {sighting["case"] for sighting in entry["seen_in"]}
    reports = {report["url"] for report in [*entry["references"], entry["earliest_public_report"]] if "url" in report}
    for slot, artifacts in entry["detection"].items():
        for i, artifact in enumerate(artifacts, 1):
            where = f"detection.{slot}[{i}]"
            wanted, other = ("basis", "source") if artifact["status"] == "seen in cases" else ("source", "basis")
            if wanted not in artifact or other in artifact:
                yield f"[schema] {where}: an artifact {'seen in cases needs a basis and has no source' if wanted == 'basis' else 'that is reported needs a source and has no basis'}"
            yield from (f"[case link] {where}: {case!r} is not a case under seen_in" for case in artifact.get("basis", []) if case not in seen)
            if "source" in artifact and artifact["source"] not in reports:
                yield f"[detection] {where}: the source is not one of the reports of this entry"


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
            if problem := patterns.unsafe(text):
                yield f"[rule] {where}: {problem}"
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
ON_ATTACK = ("test", "stable")    # the Sigma status of a rule that matched recorded events of the behaviour
NOT_READ = "not applicable"    # in place of numbers on ordinary scripts, for a rule that reads another log
READ = "read in the code"    # in place of numbers, when the values of a rule were read in the code of a case and no text of it can be matched
# What the collected texts are, when they are not all scripts as served. The page shows these words, so a new phrase goes into this list.
NOTES = ("the commands printed on the case page", "unpacked code, 0 of 31 as served", "encrypted form of the script", "listing of text lines, script not stored")
PLACE = re.compile(r"(lolhub|groundwork)\.(.+)")    # a tag that names a technique of this library, or a case


def rule_places(rule):
    """The techniques and the cases that a rule names in its tags, each in the order of the file. The website shows the rule there."""
    tags = rule.get("tags") if isinstance(rule, dict) else None
    found = {"lolhub": [], "groundwork": []}
    for tag in tags if isinstance(tags, list) else []:
        if isinstance(tag, str) and (m := PLACE.fullmatch(tag)):
            found[m[1]].append(m[2])
    return found["lolhub"], found["groundwork"]


def gate(root, path):
    """Why the website does not show a rule that has no problem, or nothing. A rule is shown once its samples are there for the library
    tests, with the numbers it was measured on. This is no problem of the file, so nothing here counts as left out."""
    try:
        rule = library.read_yaml(path)
        samples = root / "tests" / "samples" / f"{path.stem}.yaml"
        if samples.is_symlink() or not samples.is_file() or samples.stat().st_size > ENTRY_BYTES:
            return "it has no samples in tests/samples/"
        data = library.read_yaml(samples)
        if sample_shape(data):
            return "its samples are not in order"
        if "measured" not in data:
            return "its samples have no measured block"
        if measured_problems(data["measured"], rule):
            return "its measured block is not in order"
    except Exception:    # a file that cannot be read is not shown either
        return "it could not be read"
    return ""


def whole(value, least=0):
    """Whether a value is a whole number. YAML reads yes and no as numbers of a kind, and those are none."""
    return type(value) is int and value >= least


def measured_problems(measured, rule):
    """What is wrong with the numbers that a rule was measured on: the texts of the case, ordinary scripts, ordinary events, and recorded
    events of the attack."""
    if not isinstance(measured, dict):
        return ["[measured] needs date, case_texts, ordinary_scripts, ordinary_events and attack_events"]
    source = rule.get("logsource") if isinstance(rule, dict) else None
    scripts = isinstance(source, dict) and source.get("category") == "ps_script"
    needed = {"date", "case_texts", "ordinary_events", "attack_events"} | ({"ordinary_scripts"} if scripts else set())
    out = [f"[measured] {key} is missing" for key in sorted(needed - set(measured))]
    out += [f"[measured] {key!r} is not known" for key in measured if key not in needed and key != "ordinary_scripts"]
    if not scripts and measured.get("ordinary_scripts", NOT_READ) != NOT_READ:
        out.append(f"[measured] ordinary_scripts: leave it out or write {NOT_READ!r} for a rule that does not read script blocks")

    def counts(key, first, word=None):
        value = measured.get(key)
        if key not in measured or key not in needed or word is not None and value == word:
            return
        if key == "case_texts" and isinstance(value, dict) and "what" in value:
            if value["what"] not in NOTES:
                out.append(f"[measured] {key}.what: is none of the phrases in NOTES")
            value = {k: v for k, v in value.items() if k != "what"}
        if not isinstance(value, dict) or set(value) != {first, "of"} or not whole(value[first]) or not whole(value["of"], 1):
            out.append(f"[measured] {key}: needs {first} and of as whole numbers" + (f", or the text {word!r}" if word else ""))
        elif value[first] > value["of"]:
            out.append(f"[measured] {key}: {first} is above of")
        elif first == "matched" and not value[first]:
            out.append(f"[measured] {key}: nothing matched")
    try:
        if "date" in measured and str(datetime.date.fromisoformat(measured["date"])) != measured["date"]:
            raise ValueError
    except (TypeError, ValueError):
        out.append("[measured] date: needs a day such as '2026-01-31'")
    counts("case_texts", "matched", READ)
    counts("ordinary_scripts", "hits")
    counts("ordinary_events", "hits")
    counts("attack_events", "matched", "none")
    if isinstance(rule, dict) and rule.get("status") in ON_ATTACK and measured.get("attack_events") == "none":
        out.append(f"[measured] attack_events: a rule with the status {rule['status']} matched recorded events of the behaviour")
    return out


def rule_problems(path, config, schema, name_rx=None, listed=None, techniques=None):
    """Everything wrong with one file in rules/, and its id. techniques: the ids of the entries, if the caller knows them."""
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
    named, cases = rule_places(rule)
    if bool(named) != bool(cases):
        problems.append("[rule] tags: a rule names its technique as lolhub.<id> and its case as groundwork.<case>, and this one has only one of the two")
    problems += [f"[case link] tags: {case!r} is not a case in config.yaml" for case in dict.fromkeys(cases) if case not in config["cases"]]
    if techniques is not None:
        problems += [f"[rule] tags: {key!r} is not the id of a technique here" for key in dict.fromkeys(named) if key not in techniques]
    # Only a tag that names something known is spared the checks of a text: any other one could be a host.
    known = {f"groundwork.{case}" for case in cases if case in config["cases"]} | {f"lolhub.{key}" for key in named if key in (techniques or ())}
    for where, text in library.strings(rule):
        if re.search(r"[^\n -~]", text):
            problems.append(f"[rule] {where}: holds a hidden or foreign sign")
        problems += name_problems(where, text, name_rx, listed, path)
        if len(text) > RULE_TEXT:          # before the patterns below: a long text can cost them minutes, and with them the hourly build
            problems.append(f"[rule] {where}: longer than {RULE_TEXT} characters")
            continue
        inside = where.startswith("detection.") and where != "detection.condition"
        if not inside and not (where.startswith("tags[") and tag.fullmatch(text) and (text.startswith("attack.") or text in known)):    # a tag from the closed list has the shape of a host
            problems += text_problems(where, text, config)
    return problems, rule.get("id")


def case_names(texts):
    """The owners of repositories with the e-mail addresses, and the names of repositories, in the texts of the indicator files of the cases,
    without the common words."""
    owners, repositories = set(), set()
    for text in texts:
        for row in csv.DictReader(io.StringIO(text, newline="")):
            if (m := re.search(r"github\.com/([^/\s]+)(?:/([^/\s?#]+))?", row["value"])):
                owners.add(m[1])
                repositories.add(m[2] or m[1])
            elif row["type"] == "email":
                owners.add(row["value"])
    return tuple({name for name in names if name.lower() not in COMMON_NAMES} for names in (owners, repositories - owners))


class Listed:
    """The names in the cases. An owner may be a victim, so a file here that names one is left out of the website. But a stranger chooses the name
    of an account, and it can be a word that a published file has long held. So the build only warns when the file held the name a day before the
    cases did, by the dates of the commits in both repositories. Without these the name counts as new. The name of a repository always only warns."""

    def __init__(self, cases):
        self.cases = cases
        self.owners, self.repositories = case_names(path.read_text(encoding="utf-8") for path in sorted((cases / "cases").glob("*/indicators.csv")))
        self.owner_rx, self.repository_rx = names_pattern(self.owners), names_pattern(self.repositories)
        self.held_before, self.versions, self.owners_at = map(functools.cache, (self.held_before, self.versions, self.owners_at))

    def held_before(self, path, name):
        """Whether a file of this library held a name, without a break until now, since a day before the cases listed that owner. A commit has the
        date at which it was made and not the one at which it was published, so a shorter time says nothing."""
        try:
            if any(feed.git(place, "rev-parse", "--is-shallow-repository").strip() != "false" for place in (path.parent, self.cases)):
                return False
            rx, since = names_pattern({name}), None
            for time, texts in self.versions(path):
                if not any(map(rx.search, texts)):
                    break
                since = time
            return since is not None and name.lower() not in self.owners_at(int(since) + DAY)
        except Exception:    # the histories do not say
            return False

    def versions(self, path):
        """The time and the texts of each version of a file on this branch, the newest first."""
        found = []
        for line in feed.git(path.parent, "log", "--first-parent", "--format=%H %ct", "--", path.name).splitlines():
            commit, time = line.split()
            try:
                found.append((time, [text for _, text in library.strings(yaml.load(feed.git(path.parent, "show", f"{commit}:./{path.name}"), library.StrictLoader))]))
            except Exception:    # deleted, or not published because it could not be read
                found.append((time, []))
        return found

    def owners_at(self, time):
        """The owners in the cases at a time, in small letters."""
        commit = feed.git(self.cases, "rev-list", "-1", "--first-parent", f"--before={time}", "HEAD").strip()
        if not commit:
            return set()
        files = [name for name in feed.git(self.cases, "ls-tree", "-r", "--name-only", "-z", commit, "--", "cases").split("\0")
                 if re.fullmatch(r"cases/[^/]+/indicators\.csv", name)]
        return {name.lower() for name in case_names(feed.git(self.cases, "show", f"{commit}:{file}") for file in files)[0]}


def names_pattern(names):
    return re.compile(r"(?<![\w-])(?:" + "|".join(map(re.escape, sorted(names))) + r")(?![\w-])", re.I) if names else None


class Found(typing.NamedTuple):
    problems: list    # what is wrong with the library as a whole: nothing can be published
    entries: dict     # file in techniques/ -> what is wrong with it: the build leaves it out
    rules: dict       # file in rules/ -> what is wrong with it: the build leaves it out
    count: int        # number of entries
    warnings: typing.Sequence = ()    # lines that the build only prints; run() counts them as problems


def run(root, cases=None):
    """Every problem, as a pull request is checked."""
    found = findings(root, cases)
    return found.problems + entry_messages(found.entries) + rule_messages(found.rules) + list(found.warnings), found.count


def examine(root, cases=None):
    """What is wrong with the library and its entries, what is wrong with single files in rules/, and the number of entries.
    Warnings are not in it."""
    found = findings(root, cases)
    return found.problems + entry_messages(found.entries), found.rules, found.count


def messages(files, form, folder=""):
    """One line for each problem. A name that is not in order is quoted, because it could hold a line of its own, and so is such a message."""
    return [f"{folder}{name if form.fullmatch(name) else repr(name)}: {message if message.isprintable() else ascii(message)}"
            for name, found in files.items() for message in found]


def crashed(found):
    """Whether the check of any file failed. Then nobody knows what is wrong with that file, or with the check."""
    return any(isinstance(message, Crashed) for bad in (found.entries, found.rules) for some in bad.values() for message in some)


def rule_messages(bad_rules):
    return messages(bad_rules, RULE_FILE, "rules/")


def entry_messages(bad_entries):
    return messages(bad_entries, ENTRY_FILE)


def is_missing(cases, key):
    """The file of a case, if the case repository does not have it."""
    name = f"cases/{key}/index.md"
    return "" if (cases / name).is_file() else name


def entry_problems(path, config, schema, name_rx, listed, rules, cases):
    """Everything wrong with one file in techniques/, except how it fits the other entries. Also the entry, if its fields are in order."""
    if path.is_symlink() or not path.is_file() or not ENTRY_FILE.fullmatch(path.name):
        return ["[file] only files named like some-name.yaml belong in techniques/"], None
    if path.stat().st_size > ENTRY_BYTES:
        return [f"[file] is larger than {ENTRY_BYTES} bytes"], None
    try:
        entry = library.read_entry(path)
    except ValueError as error:
        return [f"[yaml] {error}"], None
    shape = [f"[schema] {message}" for message in library.validate(entry, schema, schema)]
    problems = list(shape)
    if not isinstance(entry, dict):
        return problems, None
    for where, text in library.strings(entry):
        problems += list(form_problems(where, text)) or (artifact_text_problems if ARTIFACT_TEXT.fullmatch(where) else text_problems)(where, text, config)
        problems += name_problems(where, text, name_rx, listed, path)
        if SHOWN.fullmatch(where) and (m := CAVEAT.search(text)):
            problems.append(f"[wording] {where}: {m.group()!r} is a source or a caveat. Say what happens, and put the rest under limits or references")
    if shape:
        return problems, None
    if path.stem != entry["id"]:
        problems.append(f"[id] the file name and the id {entry['id']!r} differ")
        if any(other.name == f"{entry['id']}.yaml" for other in path.parent.iterdir()):
            problems.append(f"[id] {entry['id']!r} is also used by {entry['id']}.yaml")
    problems += evidence_problems(entry)
    if entry["updated"] < entry["created"]:
        problems.append("[schema] updated is earlier than created")
    if entry["updated"] > str((datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1)).date()):
        problems.append("[schema] updated is in the future")
    problems += artifact_problems(entry)
    linked = [key for artifacts in entry["detection"].values() for artifact in artifacts for key in artifact.get("basis", [])]
    linked += [key for advice in entry.get("prevention", []) for key in advice["basis"]]
    for seen in entry["seen_in"]:
        if seen["case"] not in config["cases"]:
            problems.append(f"[case link] {seen['case']!r} is not a case in config.yaml")
        else:
            linked += [seen["case"]]
    problems += [f"[case link] {name} does not exist in {cases}" for key in linked if cases and (name := is_missing(cases, key))]
    for rule in [] if library.from_report(entry) else entry.get("rules", []):
        if f"{rule['name']}.yml" not in rules:
            problems.append(f"[rule] rules/{rule['name']}.yml does not exist")
    return problems, entry


def findings(root, cases=None):
    """Everything wrong with the library."""
    for name in ("techniques", "rules", "site"):
        if (root / name).is_symlink():
            return Found([f"[{'rule' if name == 'rules' else 'file'}] {name}/ is a link and not a folder"], {}, {}, 0)
    if any(path.is_symlink() for path in (root / "site").rglob("*")):
        return Found(["[file] site/ holds a link, and only plain files belong there"], {}, {}, 0)
    try:
        config, schema = library.settings(root)
        paths = [p for p in sorted((root / "techniques").iterdir()) if p.name != ".DS_Store"]
    except (yaml.YAMLError, ValueError, OSError) as error:
        return Found([f"[yaml] {error}"], {}, {}, 0)
    if not paths:
        return Found(["[schema] no entries found"], {}, {}, 0)
    problems, bad_entries, bad_rules = [], {}, {}
    if set(library.closed_list(schema, "basis")) != set(config["cases"]):
        problems.append("[schema] the cases in config.yaml and schema.json differ")

    names, listed = set(), None
    notes = root / "internal" / "names.txt"
    if notes.is_file():
        names.update(notes.read_text(encoding="utf-8").split())
    if cases:
        listed = Listed(cases)
        if not listed.owners | listed.repositories:
            problems.append(f"[case link] no indicator files found under {cases}")
    name_rx = names_pattern(names)
    warnings = []

    def blocking(name, found, lines):
        """The problems of one file that leave it out. Its warnings are set aside, written by rule_messages() or entry_messages()."""
        warnings.extend(lines({name: [message for message in found if isinstance(message, Warned)]}))
        return [message for message in found if not isinstance(message, Warned)]

    rules, rule_ids, places = {}, {}, {}
    ids = {path.stem for path in paths if ENTRY_FILE.fullmatch(path.name)}
    if (root / "rules").is_dir():
        rules = {path.name: path for path in sorted((root / "rules").iterdir())}
    for path in rules.values():
        try:
            found, key = rule_problems(path, config, schema, name_rx, listed, ids)
            if key is not None:
                places[path.name] = rule_places(library.read_yaml(path))
        except Exception as error:    # the check of one rule must not hold back everything else
            found, key = [Crashed(f"[rule] {type(error).__name__}: could not be checked")], None
        if found := blocking(path.name, found, rule_messages):
            bad_rules[path.name] = found
        if isinstance(key, str):
            rule_ids.setdefault(key, []).append(path.name)
    for key, same in rule_ids.items():
        for name in same if len(same) > 1 else []:
            bad_rules.setdefault(name, []).append(f"[id] {key!r} is also used by {', '.join(n for n in same if n != name)}")

    good = {}
    for path in paths:
        try:
            found, entry = entry_problems(path, config, schema, name_rx, listed, rules, cases)
        except Exception as error:    # nor the check of one entry
            found, entry = [Crashed(f"[file] {type(error).__name__}: could not be checked")], None
        if found := blocking(path.name, found, entry_messages):
            bad_entries[path.name] = found
        if entry is not None:
            good[path.stem] = entry
    stems = {path.stem for path in paths if ENTRY_FILE.fullmatch(path.name)}
    for key, entry in good.items():
        for other in entry["related"]:
            if other == key or other not in stems:
                bad_entries.setdefault(f"{key}.yaml", []).append(f"[related] {other!r} is not the id of another entry")
            elif other in good and key not in good[other]["related"]:
                warnings.append(f"[related] {key}.yaml names {other!r}, and {other}.yaml does not name {key!r}")
    # A rule is shown by the entries that its tags name, and by an entry that lists it. Both have to agree, and one of them has to be there.
    listing = {}
    for key, entry in good.items():
        for rule in [] if library.from_report(entry) else entry.get("rules", []):
            listing.setdefault(f"{rule['name']}.yml", []).append(key)
    for name in rules:
        named, cases = places.get(name, ([], []))
        wrong, shown = [], set(listing.get(name, []))
        for key in dict.fromkeys(named):
            if key in good and library.from_report(good[key]):
                wrong.append(f"[rule] tags: {key!r} rests on a public report, and a rule needs a Groundwork case")
            elif key in good:
                shown.add(key)
        tagged = [key for key in named if key in good and not library.from_report(good[key])]
        seen = {sighting["case"] for key in tagged for sighting in good[key]["seen_in"]}
        wrong += [f"[case link] tags: no technique of this rule lists the case {case!r}"
                  for case in dict.fromkeys(cases) if tagged and case in config["cases"] and case not in seen]
        wrong += [f"[rule] {key}.yaml lists this rule, and its tags do not name {key!r}" for key in listing.get(name, []) if named and key not in named]
        if not shown and not wrong and not any("] tags: " in message for message in bad_rules.get(name, [])):    # a fault in the tags says why already
            wrong.append("[rule] no entry shows this rule")
        if wrong:
            bad_rules.setdefault(name, []).extend(wrong)
    return Found(problems, dict(sorted(bad_entries.items())), bad_rules, len(paths), warnings)


# --- files that only a pull request is checked for: none of them is published. On the main branch a file here that cannot be read makes tests
# fail, and with no entry or rule left out that stops the website, so a pull request with such a file must not be merged.

# A sample needs names of programs and files and the shape of a version. The zip and dll files in samples are called "sample".
SAMPLE_WORD = re.compile(r"(?<![\w.@/-])(?:[\w-]+\.exe|sample\.(?:dll|zip)|\d{1,3}\.0\.0\.0)(?![\w.@/-])", re.I)
TEMPLATE_WORD = re.compile(r"(?<![\w.@/-])(?:techniques/some-technique\.yaml|check\.py|config\.yaml|CONTRIBUTING\.md)(?![\w@/-])")


def line_problems(path, config, words, name_rx):
    """The text checks for each line of a file as it is written, so also for its comments."""
    if path.stat().st_size > ENTRY_BYTES:
        return [f"[file] is larger than {ENTRY_BYTES} bytes"], None
    text = path.read_bytes().decode("utf-8", "replace")
    if (m := re.search(r"[^\n -~]", text)):
        return [f"[text] holds the hidden or foreign sign {ascii(m.group())}"], None
    try:
        data = library.read_entry(path)
    except ValueError as error:
        return [f"[yaml] {error}"], None
    found = []
    for where, line in [(f"line {i}", line) for i, line in enumerate(text.split("\n"), 1)] + [(f"value {w}", t) for w, t in library.strings(data)]:
        if len(line) > ENTRY_TEXT:
            found.append(f"[text] {where}: is longer than {ENTRY_TEXT} characters")
            continue
        found += text_problems(where, words.sub("", line), config)
        if name_rx and (m := name_rx.search(line)):
            found.append(f"[name] {where}: {m.group()!r} is an account, repository or person name")
    return found, data


def sample_shape(data):
    """What a sample must look like: events under match and no_match, each a list of fields with text. measured may stand beside them."""
    if not isinstance(data, dict) or set(data) - {"measured"} != {"match", "no_match"}:
        return ["[schema] needs match and no_match, and beside them only measured"]
    return [f"[schema] {key}: needs a list of events, each with the fields of a rule and text as values" for key, events in data.items()
            if key != "measured" and (not isinstance(events, list) or not events or not all(
                isinstance(e, dict) and e and all(isinstance(v, str) and FIELD.fullmatch(str(k)) and "|" not in k for k, v in e.items()) for e in events))]


def pull_request_problems(root, cases=None):
    """What is wrong with tests/samples/ and templates/."""
    try:
        config = library.settings(root)[0]
    except (yaml.YAMLError, ValueError, OSError):
        return []    # findings() names this one
    listed = Listed(cases) if cases else None
    name_rx = names_pattern(listed.owners | listed.repositories) if cases else None
    rules = {path.stem for path in (root / "rules").glob("*.yml")}
    out = []
    for folder, known in (("tests/samples", {f"{name}.yaml" for name in rules}), ("templates", {"technique.yaml"})):
        place = root / folder
        if folder == "tests/samples" and not rules and not place.is_symlink() and not place.exists():
            continue    # no rule, no samples
        if place.is_symlink() or place.parent.is_symlink() or not place.is_dir():
            out.append(f"{folder}/: [file] is not a folder")
            continue
        files = {path.name: path for path in sorted(place.iterdir()) if path.name != ".DS_Store"}
        out += [f"{folder}/{name}: [file] is missing" for name in sorted(known - set(files)) if ENTRY_FILE.fullmatch(name)]
        for name, path in files.items():
            if name not in known or path.is_symlink() or not path.is_file():
                found = ["[file] does not belong here" + (", because no rule has this name" if folder != "templates" else "")]
            elif folder == "templates":
                found = line_problems(path, config, TEMPLATE_WORD, name_rx)[0]
            else:
                found, data = line_problems(path, config, SAMPLE_WORD, name_rx)
                # A command is what a sample is for, and its paths and options have the shape of names.
                found = [p for p in found if not p.startswith(("[command]", "[wording]")) and "shaped like an account" not in p]
                found += [] if data is None else sample_shape(data)
                if isinstance(data, dict) and "measured" in data:
                    try:
                        found += measured_problems(data["measured"], library.read_yaml(root / "rules" / f"{path.stem}.yml"))
                    except (yaml.YAMLError, ValueError, OSError):
                        pass    # findings() names a rule that cannot be read
            out += messages({name: found}, ENTRY_FILE, f"{folder}/")
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--cases", type=pathlib.Path, help="local checkout of the case repository")
    parser.add_argument("--pull-request", action="store_true", help="also check tests/samples/ and templates/")
    parser.add_argument("--left-out", action="store_true", help=f"only say whether a file is left out: exit code {LEFT_OUT} if so, and 1 if the check could not run")
    parser.add_argument("--root", type=pathlib.Path, default=library.ROOT, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.left_out:
        found = findings(args.root, args.cases)
        if found.problems or crashed(found):
            print("The check itself could not run.")
            return 1
        return LEFT_OUT if found.entries or found.rules else 0
    problems, count = run(args.root, args.cases)
    if args.pull_request:
        problems += pull_request_problems(args.root, args.cases)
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
