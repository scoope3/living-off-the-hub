#!/usr/bin/env python3
"""Write the website from the entries and the public indicators. Same input, same output, byte for byte.

    python3 build.py --cases ../groundwork --out _site

GitHub runs this and serves the result. See .github/workflows/website.yml.
"""
import argparse
import html
import json
import pathlib
import re
import sys
import traceback

import yaml

import art
import feed
import history
import library
import master

RULES_LEFT_OUT = 3    # the exit code when the site was written without some of the entries or rules; the workflow knows it too
WARNED = 4            # the exit code when the site was written whole, and a check warned; the workflow knows it too
SLOT_ORDER = ["repository", "account", "package_registry", "network", "endpoint"]

# The log that a rule needs with its event ids, and what one of its events is called, by the category in its logsource.
LOGS = {"ps_script": ("PowerShell Operational", [4104], "script blocks"), "process_creation": ("Sysmon", [1], "process starts"),
        "network_connection": ("Sysmon", [3], "network connections"), "dns_query": ("Sysmon", [22], "DNS queries"),
        "registry_set": ("Sysmon", [13], "registry changes"), "registry_event": ("Sysmon", [12, 13, 14], "registry changes"),
        "file_event": ("Sysmon", [11], "file creations")}
# The heading over the artifacts of each place, in the order of the Detection page.
PLACES = {"endpoint": "Endpoint Artifacts", "network": "Network Artifacts", "repository": "Repository Artifacts",
          "account": "Account Artifacts", "package_registry": "Package Registry Artifacts"}
# The logs of the page by log, in its order. Every artifact and every rule stands under one of them, see log_group.
LOG_GROUPS = ("PowerShell", "Sysmon", "Windows event logs", "Linux audit log", "Files and settings", "Web proxy", "Domain records",
              "GitHub audit and security logs", "GitHub API", "Files in the repository", "Package registries")
# The two headings over the rules. A rule of a level named here is a hunt, and every other one is fit to alert on.
RULES, HUNTS = "Detections", "Threat Hunting"
HUNT_LEVELS = ("informational", "low")
# The categories of a logsource that read the network. Every other rule reads the logs of a device.
NETWORK_LOGS = {"dns", "dns_query", "firewall", "network_connection", "proxy", "webserver"}
ATTACK_TAG = re.compile(r"attack\.(t[0-9]{4})(?:\.([0-9]{3}))?")

RUNS = ("device", "runner")    # the places where the attacker's code runs: a route marks them with the hook
# The heading of the first section of a technique page, by what the repository is.
FIRST_SECTION = {"lure": "The lure", "honest": "The bait", "compromised": "The project", "infrastructure": "The repository"}
# The ATT&CK Navigator layer. The layer format and the lowest Navigator version that reads it are those of MITRE's layer format
# specification (version 4.5). ATTACK_VERSION is the ATT&CK version that the checked ids were compared with on the ATT&CK site:
# change it only after the ids have been compared with a newer version.
LAYER_FORMAT, NAVIGATOR, ATTACK_VERSION = "4.5", "4.9.0", "20"
REPORT_FORM = "https://docs.github.com/en/communities/maintaining-your-safety-on-github/reporting-abuse-or-spam"
HOOK = ('<svg class="hook" viewBox="0 0 24 36" width="24" height="36" aria-hidden="true" focusable="false">'
        '<path d="M15 2v21a6.5 6.5 0 0 1-13 0v-4l4.5 4" fill="none" stroke="currentColor" stroke-width="2.6" '
        'stroke-linecap="round" stroke-linejoin="round"/><circle cx="15" cy="4" r="2.4" fill="currentColor"/></svg>')


# The hook once more, for the drawings, which repeat it with <use>.
HOOK_SYMBOL = ('<svg width="0" height="0" class="sr" aria-hidden="true" focusable="false"><symbol id="hk" viewBox="0 0 24 36" overflow="visible">'
               '<path d="M15 2v21a6.5 6.5 0 0 1-13 0v-4l4.5 4" fill="none" class="rim" stroke-width="9" stroke-linecap="round" stroke-linejoin="round"/>'
               '<path d="M15 2v21a6.5 6.5 0 0 1-13 0v-4l4.5 4" fill="none" stroke="currentColor" stroke-width="4" stroke-linecap="round" '
               'stroke-linejoin="round"/><circle cx="15" cy="4" r="3" fill="currentColor" stroke="none"/></symbol></svg>')


def e(text):
    return html.escape(str(text), quote=True)


def ul(items, cls=""):
    return f'<ul{cls and f" class={chr(34)}{cls}{chr(34)}"}>' + "".join(f"<li>{e(i)}</li>" for i in items) + "</ul>"


def tested(root, left_out=()):
    """The files in rules/ that the site may show, and for each other one without a problem the reason that holds it back.
    left_out: the files that the check refused."""
    import check
    shown, held = [], {}
    folder = root / "rules"
    for path in sorted(folder.glob("*.yml")) if folder.is_dir() and not folder.is_symlink() else []:
        if path.name in left_out or path.is_symlink() or not path.is_file():
            continue
        why = check.gate(root, path)
        if why:
            held[path.name] = why
        else:
            shown.append(path)
    return shown, held


def rule_places(rule):
    """The techniques and the cases that the tags of a rule name."""
    import check
    return check.rule_places(rule)


def detection_block(text):
    """The detection of a rule as its file writes it. If the lines cannot be told apart, the whole file."""
    found = re.search(r"(?ms)^detection:.*?(?=^\S|\Z)", text)
    whole = yaml.load(text, library.StrictLoader)
    try:
        if found and yaml.load(found[0], library.StrictLoader) == {"detection": whole["detection"]}:
            return found[0]
    except yaml.YAMLError:
        pass
    return text


def advice(text):
    """A line of the Defense section, with the parts between backticks as code."""
    return re.sub(r"`([^`]+)`", r"<code>\1</code>", e(text))


def code(text):
    """A field or a value as code, with places where a narrow column may break it: inside a path, and at the dots of a long key."""
    signs = r"[\\/.]" if re.fullmatch(r"[\w-]+(?:\.[\w-]+){2,}", text) else r"[\\/]"
    return "<code>" + re.sub(rf"(?<=[\w*])({signs})(?=\w)", r"\1<wbr>", e(text)) + "</code>"


def conditions(value):
    """The value of an artifact as code, with each further condition ("; Image: ...") on a line of its own."""
    return "<br>".join(code(part) for part in re.split(r"; (?=[A-Za-z][\w.-]*(?: [a-z]+){0,4}: )", value))


def log_group(slot, log):
    """The heading of the page by log for a log of one place."""
    if slot == "package_registry":
        return "Package registries"
    if "GitHub API" in log:
        return "GitHub API"
    if slot in ("account", "repository"):
        return "GitHub audit and security logs" if slot == "account" else "Files in the repository"
    for start, group in (("Sysmon", "Sysmon"), ("PowerShell", "PowerShell"), ("Web proxy", "Web proxy"), ("Linux audit log", "Linux audit log")):
        if log.startswith(start):
            return group
    if slot == "network":
        return "Domain records"
    return "Windows event logs" if log in ("Security", "System", "Application") or log.endswith(" Operational") else "Files and settings"


# The indicators on the Feeds page: the group in master.py, what one of them is called, and the word for several.
SHOWN = {"domains": ("Host", "hosts"), "ip-addresses": ("IP address", "IP addresses"), "pages": ("Page", "pages"), "file-hashes": ("SHA-256", "files"),
         "packages": ("Package", "packages"), "smart-contracts": ("Smart contract", "smart contracts"), "wallets": ("Wallet", "wallets"),
         "email-addresses": ("E-mail", "e-mail addresses"), "autonomous-systems": ("Autonomous system", "autonomous systems"), "publisher-accounts": ("Publisher account", "publisher accounts")}


def defang(name, value):
    """An indicator as a page shows it, so that no reader and no program opens it by mistake."""
    if name == "email-addresses":
        return value.replace("@", "[at]").replace(".", "[.]")
    if name in ("domains", "ip-addresses", "pages"):
        return re.sub(r"^http", "hxxp", value).replace(".", "[.]").replace(":", "[:]" if name == "ip-addresses" else ":")
    return value


def anchor(text):
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def many(n, word):
    return f"{n} {word}{'' if n == 1 else 's'}"


def tested_on(measured, category=None):
    """What a rule was measured on, in sentences. check.py has seen the numbers."""
    def hits(n):
        return f"{n:,} hit{'' if n == 1 else 's'}"
    texts, attack = measured["case_texts"], measured["attack_events"]
    out = ["The values were read in the code of the case." if isinstance(texts, str) else
           f"{texts['matched']:,} of {texts['of']:,} collected script and command texts matched" + (f" ({texts['what']})." if "what" in texts else ".")]
    events = f"{measured['ordinary_events']['of']:,} recorded {LOGS[category][2] if category in LOGS else 'events'}"
    n, scripts = measured["ordinary_events"]["hits"], measured.get("ordinary_scripts")
    if not isinstance(scripts, dict):
        out.append(f"{hits(n)} in {events}.")
    elif scripts["hits"] == n == 0:
        out.append(f"{hits(0)} in {scripts['of']:,} ordinary scripts and {events}.")
    else:
        out.append(f"{hits(scripts['hits'])} in {scripts['of']:,} ordinary scripts and {hits(n)} in {events}.")
    if attack != "none":
        out.append(f"{attack['matched']:,} of {attack['of']:,} recorded events of the attack matched.")
    return " ".join(out)


class Site:
    def __init__(self, root, cases=None, left_out=(), entries_out=(), detections=None):
        """left_out and entries_out: names of files in rules/ and in techniques/ that must not be published.
        detections: whether the site shows detections at all. The default is show_detections in config.yaml, and without that line it is no."""
        self.config, self.schema, pairs = library.load(root, entries_out)
        self.detections = self.config.get("show_detections") is True if detections is None else detections
        self.feed = self.all = None
        if cases:
            self.feed = feed.Feed(history.on_disk(cases))
            self.feed.check()
            self.all = master.Master(self.feed)
            self.all.check()
            self.history = history.History(cases, self.config["feed_start"], self.config["stix_start"])
        self.roles = library.closed_list(self.schema, "repository_role")
        self.where = library.closed_list(self.schema, "where")
        self.entries = []
        # The rules that may be shown, with what each file holds, and the entries that their tags name.
        self.rule_data = {path.stem: library.read_yaml(path) for path in (tested(root, left_out)[0] if self.detections else [])}
        self.measured = {name: library.read_yaml(root / "tests" / "samples" / f"{name}.yaml")["measured"] for name in self.rule_data}
        tagged = {}
        for name, rule in self.rule_data.items():
            for key in dict.fromkeys(rule_places(rule)[0]):
                tagged.setdefault(key, []).append(name)
        for _, x in sorted(pairs, key=lambda pair: pair[1]["name"].lower()):
            # Only a Groundwork case puts a rule on the site. An entry can list a rule with a sentence of its own, and it also gets every
            # rule whose tags name it, with the description of the rule as the sentence.
            named = [] if library.from_report(x) else [r for r in x.get("rules", []) if r["name"] in self.rule_data]
            listed = {r["name"] for r in named}
            kept = named + [{"name": name, "about": self.rule_data[name]["description"]}
                            for name in ([] if library.from_report(x) else tagged.get(x["id"], [])) if name not in listed]
            hidden = () if self.detections else ("detection", "rules")    # taken out here, so that no page and no export can hold them
            x = {k: v for k, v in x.items() if k not in hidden and k != "rules"}
            self.entries.append({**x, "rules": kept} if kept else x)
        self.name = self.config["name"]
        self.rules = {r["name"]: library.rule_path(root, r["name"]) for x in self.entries for r in x.get("rules", [])}

    # --- shared parts

    def page(self, title, description, body, up="", current=""):
        def nav(href, label, key):
            here = ' aria-current="page"' if key == current else ""
            return f'<a href="{up}{href}"{here}>{label}</a>'
        brand = " ".join(f"<span>{e(part)}</span>" for part in re.split(r"(?<=:) ", self.name))    # a narrow screen breaks after the colon
        return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark light">
<meta name="referrer" content="no-referrer">
<title>{e(title)}</title>
<meta name="description" content="{e(description)}">
<link rel="icon" href="{up}assets/icon.svg" type="image/svg+xml">
<link rel="stylesheet" href="{up}assets/style.css">
<script src="{up}assets/theme.js"></script>
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<header class="top wrap">
<a class="brand" href="{up}index.html">{HOOK}<span>{brand}</span></a>
<nav aria-label="Main">{nav("index.html", "Techniques", "index")}{nav("coverage.html", "Detection", "coverage") if self.detections else ""}{nav("indicators.html", "Feeds", "indicators") if self.feed else ""}{nav("contribute.html", "Contribute", "contribute")}{nav("about.html", "About", "about")}</nav>
<button class="theme" type="button" hidden>Light mode</button>
</header>
<main id="main" class="wrap" tabindex="-1">
{body}
</main>
</body>
</html>
"""

    def route(self, entry, cls=""):
        items, before = [], None
        for step in entry["route"]:
            mark = HOOK if step["where"] in RUNS else '<span class="dot" aria-hidden="true"></span>'
            place = e(self.where[step["where"]][0])       # written out where the place changes, and for a screen reader on every step
            place = f'<span class="place">{place}<span class="sr">: </span></span>' if step["where"] != before else f'<span class="sr">{place}: </span>'
            items.append(f'<li class="on-{e(step["where"])}">{mark}<span class="step{"" if step["where"] != before else " same"}">{place}{e(step["step"])}</span></li>')
            before = step["where"]
        return f'<ol class="route {cls}" aria-label="The steps, in order">{"".join(items)}</ol>'

    # --- pages

    def labels(self, x, name):
        """The labels of an entry's values from one closed list, in the order of the list."""
        known = library.closed_list(self.schema, name)
        return [known[key][0] for key in known if key in x[name]]

    def drawing(self, x):
        """The drawing of a technique. A new entry without one shows the hook alone."""
        return self.picture(art.DRAWINGS.get(x["id"]))

    def picture(self, inside):
        inside = inside or art.hook(124, 46, 108)
        return f'<svg class="art" viewBox="0 0 320 200" aria-hidden="true" focusable="false">{inside}</svg>'

    def features(self):
        """Each GitHub feature that a technique names: its key, title and sentence, the techniques that name it first, and the others."""
        for key, (title, about) in library.closed_list(self.schema, "github_feature").items():
            mine = [x for x in self.entries if x["github_feature"][0] == key]
            others = [x for x in self.entries if key in x["github_feature"][1:]]
            if mine or others:
                yield key, title, about, mine, others

    def door(self, key, title, text):
        return f'<a class="w w-{e(key)}" href="#{e(key)}">{e(title)}<span>{text}</span></a>'

    def index(self):
        """The techniques under the GitHub feature that each one names first, every feature in a look of its own. The features stand in the order of
        the list in the schema. Above them is a repository page with each feature in its place, and below them all names from A to Z."""
        stages = library.closed_list(self.schema, "stage")
        link = lambda x: f'<a href="techniques/{e(x["id"])}.html">{e(x["name"])}</a>'
        doors, worlds = "", ""
        for key, title, about, mine, others in self.features():
            doors += self.door(key, title, many(len(mine) + len(others), "technique"))
            rows = ""
            for x in mine:
                shown = re.split(r"(?<=[.]) (?=[A-Z])", x["summary"], maxsplit=1)[0]
                rows += (f'<li>{self.drawing(x)}<div><h3>{link(x)}</h3><p class="tactic">{e(", ".join(stages[s][0] for s in x["stage"]))}</p>'
                         f'<p>{e(shown)}</p>{self.report_label(x)}</div></li>')
            rows = f'<ul{" class=" + chr(34) + "one" + chr(34) if len(mine) == 1 else ""}>{rows}</ul>' if rows else ""
            more = f'<p class="more">See also {", ".join(map(link, others))}</p>' if others else ""
            worlds += f'<section class="world w w-{e(key)}" id="{e(key)}"><header><h2>{e(title)}</h2><p>{e(about)}</p></header>{rows}{more}</section>'
        names = "".join(f"<li>{link(x)}</li>" for x in self.entries)
        body = f"""{HOOK_SYMBOL}<div class="intro">
<h1>What are you looking at?</h1><p>Pick the part of GitHub to see how attackers abuse it. The hook marks what they put there.</p></div>
<nav class="repo" aria-label="GitHub features">{doors}</nav>
<div class="worlds">{worlds}</div>
<section class="names"><h2>All techniques</h2><ul>{names}</ul></section>"""
        return self.page(f"{self.name} | GitHub abuse techniques for defenders", self.config["tagline"], body, current="index")

    def report_label(self, x, link=False):
        """Who reported the technique, for an entry that rests on a public report. Every other entry has none."""
        if not library.from_report(x):
            return ""
        first = x["references"][0]
        return f'<p class="note">Source: {self.outside(first)}</p>' if link else f'<p class="quiet">Reported by {e(first["publisher"])}</p>'

    def outside(self, r):
        when = f'<time datetime="{e(r["date"])}">{e(r["date"])}</time>'
        label = f'{e(r["title"])}</a>, {e(r["publisher"])}, {when}' if "title" in r else f'{e(r["publisher"])}, {when}</a>'
        return f'<a href="{e(r["url"])}" rel="noopener noreferrer">{label}'

    def case_link(self, case, source):
        return f'{self.config["cases_url"]}/cases/{case}/index.md'

    def rule(self, name, about, tag, up="", kind=False):
        """A rule: the title, the sentence, the facts, what it matches and the download. kind: with its heading as a label and an address of its
        own, for the Detection page. The same rule in another language gets a further <details> here."""
        path = self.rules[name]
        title = e(self.rule_data[name]["title"])
        start = f'<li id="{e(name)}"><p class="kind">{self.rule_kind(name)}</p>' if kind else "<li>"
        return (f'{start}<{tag}>{title}</{tag}><p>{e(about)}</p>{self.rule_facts(name)}'
                f'<details><summary>Sigma<span class="sr">: {title}</span></summary>'
                f'<pre tabindex="0" role="region" aria-label="{title}"><code>{e(detection_block(path.read_text(encoding="utf-8")))}</code></pre></details>'
                f'<p><a href="{up}rules/{e(path.name)}" download>Download<span class="sr"> the rule {title}</span></a></p></li>')

    def rule_kind(self, name):
        return "Threat hunting" if self.rule_data[name]["level"] in HUNT_LEVELS else "Detection"

    def by_level(self, names):
        """Rules with the highest level at the top."""
        levels = ["critical", "high", "medium", "low", "informational"]
        return sorted(names, key=lambda name: (levels.index(self.rule_data[name]["level"]), name))

    def rule_lists(self, rules, tag, up=""):
        """The rules under their two headings. rules: a name and its sentence for each. tag: the heading of a rule."""
        out, about = [], dict(rules)
        for heading, kind in ((RULES, "Detection"), (HUNTS, "Threat hunting")):
            found = [name for name in self.by_level(about) if self.rule_kind(name) == kind]
            if found:
                out.append((heading, '<ul class="rules">' + "".join(self.rule(name, about[name], tag, up) for name in found) + "</ul>"))
        return out

    def rule_table(self, names, page=""):
        """Rules in short: what each one catches, the log it needs and its level. page: the page that holds the rules in full."""
        out = ""
        for name in self.by_level(names):
            log, events = self.rule_log(name)
            cells = (("Rule", f'<a href="{page}#{e(name)}">{e(self.rule_data[name]["title"])}</a>'), ("Technique", self.rule_links(name)),
                     ("Log", e(log) + (f' {", ".join(map(str, events))}' if events else "")), ("Level", e(self.rule_data[name]["level"])),
                     ("Type", self.rule_kind(name)))
            out += "<tr>" + "".join(f'<td data-label="{label}"><div>{cell}</div></td>' for label, cell in cells) + "</tr>"
        head = "".join(f'<th scope="col" class="{label.lower()}">{label}</th>' for label in ("Rule", "Technique", "Log", "Level", "Type"))
        return f'<table class="artifacts rule-table" aria-label="Rules"><thead><tr>{head}</tr></thead><tbody>{out}</tbody></table>'

    def rule_links(self, name):
        return ", ".join(f'<a href="techniques/{e(x["id"])}.html">{e(x["name"])}</a>' for x in self.rule_users(name))

    def rule_users(self, name):
        """The entries that show a rule."""
        return [x for x in self.entries if name in [r["name"] for r in x.get("rules", [])]]

    def rule_cases(self, name):
        """The cases that the tags of a rule name, each once. A case that config.yaml does not list has no page to link to."""
        return [case for case in dict.fromkeys(rule_places(self.rule_data[name])[1]) if case in self.config["cases"]]

    def rule_attack(self, name):
        """The ATT&CK techniques in the tags of a rule, as they are written on the ATT&CK site."""
        tags = [ATTACK_TAG.fullmatch(str(tag)) for tag in self.rule_data[name].get("tags", [])]
        return [m[1].upper() + (f".{m[2]}" if m[2] else "") for m in tags if m]

    def rule_log(self, name):
        """The log that a rule needs, and the ids of its events."""
        source = self.rule_data[name]["logsource"]
        known = LOGS.get(source.get("category"))
        return (known[0], known[1]) if known else (source.get("category") or source.get("service") or source["product"], [])

    def rule_tested(self, name):
        return tested_on(self.measured[name], self.rule_data[name]["logsource"].get("category"))

    def rule_place(self, name):
        """The place whose logs a rule reads."""
        return "network" if self.rule_data[name]["logsource"].get("category") in NETWORK_LOGS else "endpoint"

    def rule_facts(self, name):
        """What a page says about a rule beside its title, as a list of facts and not as a text."""
        rule = self.rule_data[name]
        rows = []
        rows.append(("Case", ", ".join(f'<a href="{e(self.case_link(case, "case-page"))}" rel="noopener noreferrer">{e(self.config["cases"][case])}</a>'
                                       for case in self.rule_cases(name))))
        log, events = self.rule_log(name)
        rows.append(("Log", e(log)))
        rows.append(("Event ID", ", ".join(map(str, events))))
        rows.append(("Level", e(rule["level"])))
        rows.append(("ATT&amp;CK", ", ".join(f'<a href="https://attack.mitre.org/techniques/{e(key.replace(".", "/"))}/" rel="noopener noreferrer">{e(key)}</a>'
                                             for key in self.rule_attack(name))))
        rows.append(("False positives", "<br>".join(map(e, rule["falsepositives"]))))
        rows.append(("Status", e(rule["status"])))
        rows.append(("Tested", e(self.rule_tested(name))))
        return '<dl class="rule-facts">' + "".join(f"<div><dt>{label}</dt><dd>{value}</dd></div>" for label, value in rows if value) + "</dl>"

    def detection(self, x):
        """The Detection section of a technique page: its rules, and its artifacts by place in one table. Nothing if it has none."""
        rules = [(r["name"], r["about"]) for r in x.get("rules", [])]
        table = self.artifacts([x], [slot for slot in PLACES if x["detection"][slot]], label=f'Artifacts of {x["name"]}')
        return ("".join(f"<h3>{heading}</h3>{found}" for heading, found in self.rule_lists(rules, "h4", up="../"))
                + (f"<h3>Artifacts</h3>{table}" if table else ""))

    def rows(self, found):
        """Dated lines: the date, what was seen, and where it is from."""
        return '<ul class="dated">' + "".join(f'<li><span class="when">{when}</span><div>{what}</div></li>' for when, what in found) + "</ul>"

    def entry(self, x):
        """A technique in five parts, with a bar of links to them: the attack, the defense, the detection, where it was seen, and the reports."""
        home, parts = x["github_feature"][0], []

        def add(title, inner):
            parts.append((title, f'<section id="{anchor(title)}"><h2>{title}</h2>{inner}</section>'))

        def card(title, items, tag="ul", more=""):
            return f'<div class="card"><h3>{title}</h3><{tag}>{"".join(f"<li>{advice(i)}</li>" for i in items)}</{tag}>{more}</div>' if items else ""

        steps = "".join(f'<li><span class="number w w-{e(home)}" aria-hidden="true">{i}</span><span>{e(text)}</span></li>' for i, text in enumerate(x["how_it_works"], 1))
        variants = f'<details class="variants"><summary>{many(len(x["variants"]), "variant")}</summary>{ul(x["variants"])}</details>' if x["variants"] else ""
        add("Attack", f'<div class="attack"><div class="card"><h3>{FIRST_SECTION[x["repository_role"]]}</h3><p>{e(x["what_the_visitor_sees"])}</p></div>'
                      f'<ol class="how">{steps}</ol></div>{variants}')
        form = "" if x["repository_role"] in ("honest", "compromised") else f'<p class="form"><a href="{REPORT_FORM}" rel="noopener noreferrer">Report a malicious repository or account</a></p>'
        add("Defense", '<div class="cards">' + card("Prevention", x["for_visitors"]["what_to_do"]) + card("Response", x["for_visitors"].get("response", []), "ol")
            + card("For organisations", [p["advice"] for p in x.get("prevention", [])]) + card("Reporting", x["report_to"], more=form) + "</div>")
        if self.detections and (found := self.detection(x)):
            add("Detection", found)
        if x["seen_in"]:
            add("Sightings", self.rows((e(s["dates"]), f'<p>{e(s["shows"])}</p><p class="quiet"><a href="{e(self.case_link(s["case"], s["source"]))}" rel="noopener noreferrer">'
                                                       f'{e(self.config["cases"][s["case"]])}</a></p>') for s in x["seen_in"]))
        first = x["earliest_public_report"]
        reports = ([first] if first["status"] == "found" else []) + x["references"]
        if reports:
            add("Reports", self.rows((f'<time datetime="{e(r["date"])}">{e(r["date"])}</time>', f'<p><a href="{e(r["url"])}" rel="noopener noreferrer">{e(r.get("title") or r["publisher"])}</a></p>'
                                      + (f'<p class="quiet">{e(r["publisher"])}</p>' if "title" in r else "")) for r in reports))
        attack = "<br>".join(f'<a href="https://attack.mitre.org/techniques/{e(a["id"].replace(".", "/"))}/" rel="noopener noreferrer">{e(a["id"])}</a> {e(a["name"])}'
                             f'{"" if a["check"] == "checked" else " (to be checked)"}' for a in x["attack"])
        note = f'<p class="note">{e(self.roles[x["repository_role"]][1])}</p>' if x["repository_role"] in ("honest", "compromised") else ""
        known = f'<p class="quiet known">Also called: {e(", ".join(x["aliases"]))}</p>' if x["aliases"] else ""
        stages = library.closed_list(self.schema, "stage")
        tactics = "".join(f'<li class="at-{e(s)}">{e(stages[s][0])}</li>' for s in x["stage"])
        facts = "".join(f"<div><dt>{name}</dt><dd>{value}</dd></div>" for name, value in (
            ("Tactics", f'<ul class="tactics" aria-label="ATT&amp;CK tactics">{tactics}</ul>'), ("GitHub feature", e(", ".join(self.labels(x, "github_feature")))),
            ("Aimed at", e(", ".join(self.labels(x, "target")))), ("ATT&amp;CK", attack)) if value)
        place = library.closed_list(self.schema, "github_feature")[home][0]
        first_sentence, _, rest = re.sub(r"(?<=[.)]) (?=[A-Z])", "\n", x["summary"], count=1).partition("\n")
        bar = "".join(f'<a href="#{anchor(title)}">{title}</a>' for title, _ in parts)
        body = f"""{HOOK_SYMBOL}<article>
<div class="scene w w-{e(home)}"><div><p class="back"><a href="../index.html#{e(home)}">{e(place)}</a></p>
<h1>{e(x["name"])}</h1>
<p class="lead">{e(first_sentence)}</p>{f'<p class="more">{e(rest)}</p>' if rest else ""}</div>{self.drawing(x)}</div>
<dl class="strip">{facts}</dl>{known}{self.report_label(x, link=True)}{note}
<div class="panel">{self.route(x, "large")}</div>
<nav class="parts" aria-label="On this page">{bar}</nav>
<div class="body">{"".join(section for _, section in parts)}</div>
</article>"""
        return self.page(f'{x["name"]} | {self.name}', x["summary"], body, up="../")

    # --- detection

    def coverage(self, x):
        """How many artifacts an entry has for each place, and how many rules. For entries.json only."""
        count = {slot: {"seen_in_cases": sum(c["status"] == "seen in cases" for c in x["detection"][slot]),
                        "reported": sum(c["status"] == "reported" for c in x["detection"][slot])} for slot in SLOT_ORDER}
        return {**count, "rules": len(x.get("rules", [])), "on_device": self.on_device(x)}

    def artifact_source(self, x, artifact):
        """The cases or the report that an artifact comes from, as links."""
        if "source" in artifact:
            first = x["earliest_public_report"]
            report = next(r for r in [*x["references"], *([first] if first["status"] == "found" else [])] if r["url"] == artifact["source"])
            return [f'<a href="{e(report["url"])}" rel="noopener noreferrer">{e(report["publisher"])}</a>']
        return [f'<a href="{e(self.case_link(case, "case-page"))}" rel="noopener noreferrer">{e(self.config["cases"][case])}</a>' for case in artifact["basis"]]

    def artifacts(self, entries, slots, technique=False, group=None, label=None):
        """Artifacts as a table. The same artifact of two techniques is one row. The table has a column for the event id once a row has one.
        slots: the places to show; more than one get a heading each inside the table, unless technique is set.
        technique: with a column that names the techniques, for the page by log. group: only the artifacts of this group of logs."""
        rows = {}
        for slot in slots:
            for x in entries:
                for a in x["detection"][slot]:
                    if group and log_group(slot, a["log"]) != group:
                        continue
                    ids = a.get("event_id", [])
                    key = ("" if technique else slot, a["log"], tuple(ids if isinstance(ids, list) else [ids]), a["field"], a["value"])
                    users, sources = rows.setdefault(key, ({}, {}))
                    users[f'<a href="techniques/{e(x["id"])}.html">{e(x["name"])}</a>'] = True
                    sources.update(dict.fromkeys(self.artifact_source(x, a)))
        if not rows:
            return ""
        with_ids = any(key[2] for key in rows)
        labels = ["Log", *(["Event ID"] if with_ids else []), "Field", "Value", *(["Technique"] if technique else []), "Source"]
        out, before = "", None
        places = [""] if technique else list(slots)
        for (slot, log, ids, field, value), (users, sources) in sorted(rows.items(), key=lambda row: (places.index(row[0][0]), row[0][1].lower(), *row[0][2:])):
            if slot != before and not technique and len(slots) > 1:
                out += f'<tr class="place"><th scope="rowgroup" colspan="{len(labels)}">{e(PLACES[slot])}</th></tr>'
            before = slot
            cells = [("Log", e(log)), *([("Event ID", ", ".join(map(str, ids)))] if with_ids else []), ("Field", code(field)),
                     ("Value", conditions(value)), *([("Technique", ", ".join(users))] if technique else []), ("Source", ", ".join(sources))]
            out += "<tr>" + "".join(f'<td data-label="{label}"><div>{cell}</div></td>' if cell else "<td></td>" for label, cell in cells) + "</tr>"
        head = "".join(f'<th scope="col" class="{label.lower().replace(" ", "-")}">{label}</th>' for label in labels)
        return f'<table class="artifacts" aria-label="{e(label or PLACES[slots[0]])}"><thead><tr>{head}</tr></thead><tbody>{out}</tbody></table>'

    def on_device(self, x):
        """Whether a step of the technique takes place on the device, or may do so because it is not known."""
        return any(step["where"] in (*RUNS, "unknown") for step in x["route"])

    def views(self, here):
        """The links between the two pages of detections."""
        pages = (("coverage.html", "By GitHub feature"), ("logs.html", "By log"))
        return '<nav class="views" aria-label="Detection">' + "".join(
            f'<a href="{href}"{" aria-current=" + chr(34) + "page" + chr(34) if href == here else ""}>{label}</a>' for href, label in pages) + "</nav>"

    def coverage_page(self):
        """The Detection page: a repository page as the way in, the rules in short, and then under each GitHub feature its techniques with their
        rules and artifacts. Each technique stands in full under the feature that it names first."""
        doors = worlds = ""
        shown = set()    # a rule of two techniques stands in full under the first one
        for key, title, _, mine, others in self.features():
            blocks, rules, count = "", 0, 0
            for x in mine:
                names = {r["name"]: r["about"] for r in x.get("rules", [])}
                new = "".join(self.rule(name, names[name], "h4", kind=True) for name in self.by_level(names) if name not in shown)
                again = ", ".join(f'<a href="#{e(name)}">{e(self.rule_data[name]["title"])}</a>' for name in self.by_level(names) if name in shown)
                shown |= set(names)
                table = self.artifacts([x], [slot for slot in PLACES if x["detection"][slot]], label=f'Artifacts of {x["name"]}')
                if not names and not table:
                    continue
                rules, count = rules + len(names), count + sum(len(x["detection"][slot]) for slot in PLACES)
                blocks += (f'<article id="{e(x["id"])}"><header><div class="thumb w w-{e(key)}">{self.drawing(x)}</div>'
                           f'<h3><a href="techniques/{e(x["id"])}.html">{e(x["name"])}</a></h3></header>'
                           + (f'<ul class="rules">{new}</ul>' if new else "") + (f'<p>See also {again}</p>' if again else "") + table + "</article>")
            others = [x for x in others if x.get("rules") or any(x["detection"].values())]
            if not blocks and not others:
                continue
            total = ", ".join([many(rules, "rule")] * bool(rules) + [many(count, "artifact")] * bool(count)) or many(len(others), "technique")
            doors += self.door(key, title, total)
            more = ", ".join(f'<a href="#{e(x["id"])}">{e(x["name"])}</a>' for x in others)
            worlds += (f'<section class="covered" id="{e(key)}"><header class="w w-{e(key)}"><h2>{e(title)}</h2></header>{blocks}'
                       + (f'<p class="more">See also {more}</p>' if more else "") + "</section>")
        table = f'<section class="all-rules"><h2>Rules</h2>{self.rule_table(self.rules)}<p><a href="rules/index.json">Rules as JSON</a></p></section>' if self.rules else ""
        body = f"""{HOOK_SYMBOL}<div class="intro"><h1>Detection</h1><p>Pick the part of GitHub you want to cover, or start from the logs you have.</p></div>
{self.views("coverage.html")}
<nav class="repo" aria-label="GitHub features">{doors}</nav>
{table}
{worlds}"""
        return self.page(f"Detection | {self.name}", "Sigma rules to download, and the artifacts of each technique in endpoint logs, network logs and on GitHub.",
                         body, current="coverage")

    def logs_page(self):
        """The same rules and artifacts under the log that shows them."""
        links = sections = ""
        for group in LOG_GROUPS:
            rules = [name for name in self.rules if log_group(self.rule_place(name), self.rule_log(name)[0]) == group]
            table = self.artifacts(self.entries, list(PLACES), technique=True, group=group, label=f"Artifacts in {group}")
            if not rules and not table:
                continue
            total = ", ".join([many(len(rules), "rule")] * bool(rules) + [many(table.count("<tr><td"), "artifact")] * bool(table))
            links += f'<li><a href="#{anchor(group)}">{e(group)}</a> <span class="quiet">{total}</span></li>'
            heads = ("<h3>Rules</h3>", "<h3>Artifacts</h3>") if rules and table else ("", "")
            sections += (f'<section class="log-group" id="{anchor(group)}"><h2>{e(group)}</h2>'
                         + (heads[0] + self.rule_table(rules, "coverage.html") if rules else "") + (heads[1] + table if table else "") + "</section>")
        body = f"""<div class="intro"><h1>Detection by log</h1><p>Pick a log to see what each technique leaves in it.</p></div>
{self.views("logs.html")}
<ul class="logs">{links}</ul>
{sections}"""
        return self.page(f"Detection by log | {self.name}", "The Sigma rules and artifacts of each technique, sorted by the log that shows them.", body, current="coverage")

    def rules_index(self):
        """Every rule that the site shows, with the facts of the Detection page, for a program to read."""
        site, out = self.config["site_url"], []
        for name in sorted(self.rules):
            rule = self.rule_data[name]
            out.append({
                "name": name, "title": rule["title"], "id": rule["id"], "status": rule["status"], "level": rule["level"],
                "description": rule["description"], "kind": self.rule_kind(name).lower(),
                "place": self.rule_place(name), "log": self.rule_log(name)[0], "event_ids": self.rule_log(name)[1], "logsource": rule["logsource"],
                "attack": self.rule_attack(name), "falsepositives": rule["falsepositives"], "detection": rule["detection"],
                "measured": self.measured[name], "tested": self.rule_tested(name),
                "techniques": [{"id": x["id"], "name": x["name"], "url": f'{site}/techniques/{x["id"]}.html'} for x in self.rule_users(name)],
                "cases": [{"id": case, "title": self.config["cases"][case], "url": self.case_link(case, "case-page")} for case in self.rule_cases(name)],
                "url": f'{site}/rules/{self.rules[name].name}'})
        return json.dumps({"name": self.name, "count": len(out), "rules": out}, indent=2, ensure_ascii=False) + "\n"

    # --- other pages

    def about(self):
        cases = e(self.config["cases_name"])
        home = e(self.config["cases_url"].split("/blob/")[0])
        layer = ' The ATT&amp;CK techniques they map to are in a <a href="attack-layer.json">layer for the ATT&amp;CK Navigator</a>.' if self.mapped() else ""
        server = (f' An AI assistant can look up the techniques and check an indicator through a <a href="{e(self.config["repository_url"])}/tree/main/mcp" '
                  'rel="noopener noreferrer">read-only MCP server</a> that runs from a copy of the repository.')
        rules = ("\n<section><h2>Testing</h2>\n<p>Every rule is run over the scripts of its case, or its values are read in the code, and it is run over ordinary Windows data. "
                 "The numbers stand beside the rule. Its Sigma status stays experimental until it has matched recorded events of the attack. "
                 "The artifacts in the tables come from the cases and reports and were not run against logs.</p></section>") if self.detections else ""
        body = f"""<div class="intro"><h1>About</h1>
<p>{e(self.config["short_name"])} is a framework for defenders. It describes how GitHub features are abused: to reach people and the tools that act for them, to get into projects, and to serve attacks that began elsewhere. Each technique comes with {"ways to detect and prevent it" if self.detections else "ways to prevent it"}, and the indicators come as feeds. A technique rests on one of the <a href="{home}" rel="noopener noreferrer">{cases} cases</a>, where the evidence, screenshots and corrections are, or its page names the public report it is based on. New techniques, detection rules and fixes from the community are welcome.</p></div>
<div class="prose">{rules}
<section><h2>Reuse</h2>
<p>The text and the data are under <a href="https://creativecommons.org/licenses/by/4.0/" rel="noopener noreferrer">CC BY 4.0</a> with credit to {e(self.config["short_name"])}, and the code is under the MIT License. You can also get the techniques <a href="entries.json">as JSON</a>, and if something should be different, you can <a href="contribute.html">suggest a change</a>.{layer}{server}</p></section>
</div>"""
        return self.page(f"About | {self.name}", f"What {self.config['short_name']} is and how its content can be reused.", body, current="about")

    def contribute(self):
        repo = e(self.config["repository_url"])

        def link(path, text):
            return f'<a href="{repo}/{path}" rel="noopener noreferrer">{text}</a>'

        def way(title, text, form):
            return f'<li><h2>{link(f"issues/new?template={form}.yml", title)}</h2><p>{text}</p></li>'
        ways = (
            way("Technique", "A way of abusing GitHub that is not listed yet, with a public report or a Groundwork case as its source.", "technique"),
            way("Detection rule", "A Sigma rule for a technique with a Groundwork case. It is shown here with the numbers it was measured on.", "rule"),
            way("Correction", "A mistake in a text or a link, or a rule or an indicator that matches something harmless.", "correction"))
        private = f'<a href="{repo}/security/advisories/new" rel="noopener noreferrer">private report</a>'
        body = f"""<div class="intro"><h1>Contribute</h1>
<p>Send a technique, a detection rule or a correction with a form on GitHub.</p></div>
<ul class="feeds" aria-label="What to send">{"".join(ways)}</ul>
<div class="prose">
<section><h2>Pull requests</h2>
<ol><li>For a technique, copy the {link("blob/main/templates/technique.yaml", "template")} into techniques/ and fill it in. For a rule, add a Sigma file to rules/.</li>
<li>Run check.py. It names what is missing or not allowed.</li>
<li>Open a pull request. {link("blob/main/CONTRIBUTING.md", "CONTRIBUTING.md")} has the commands and the rules.</li></ol></section>
<section><h2>Checks</h2>
<ul><li>Every pull request is checked for missing fields, live addresses, commands and names.</li>
<li>A person reads every change before it goes on the site.</li>
<li>A technique without a Groundwork case names the public report it comes from.</li>
<li>The feeds hold only indicators from the Groundwork cases. Addresses sent here are not added.</li></ul></section>
<section><h2>Abuse and vulnerabilities</h2>
<p>Don't post these here. <a href="{REPORT_FORM}" rel="noopener noreferrer">Report a malicious repository or account</a> to GitHub, and send a vulnerability in GitHub to its <a href="https://bounty.github.com/" rel="noopener noreferrer">bug bounty program</a>. Send a vulnerability in LOLHub itself as a {private}.</p></section>
</div>"""
        return self.page(f"Contribute | {self.name}", "How to send a technique, a detection rule or a correction.", body, current="contribute")

    def indicators(self):
        """The four formats of the one list, and then the threats with their indicators. The files by case keep their addresses, and are not listed."""
        base = self.config["site_url"]

        def way(title, path, folder=""):
            return f'<li><h2>{title}</h2><code><a href="{e(path)}">{e(f"{base}/{folder or path}")}</a></code></li>'
        ways = (way("All indicators", "feed/all.json"), way("STIX 2.1", "feed/stix/all.json"),
                way("MISP", "feed/all/misp/manifest.json", "feed/all/misp"), way("Host list", "feed/hosts.txt"))
        body = f"""{HOOK_SYMBOL}<div class="intro"><h1>Feeds</h1></div>
<ul class="feeds">{"".join(ways)}</ul>
{self.threats()}"""
        return self.page(f"Feeds | {self.name}", "All indicators behind the techniques as JSON, STIX 2.1, a MISP feed and a host list, and the threats they belong to.",
                         body, current="indicators")

    def threats(self):
        """Every case as a threat: what it does, its techniques, how many indicators it has of each kind, and the indicators. The repositories are
        counted, and the file of the case holds them."""
        groups, about = self.all.groups, self.config["threats"]
        found = {case: {} for case in [*sorted(self.feed.titles.keys() - about.keys()), *about] if case in self.feed.titles}
        for name in ("repositories", *SHOWN):
            for row in groups[name]:
                for case in row["cases"].split("; "):
                    found[case].setdefault(name, []).append(row)
        words = {"repositories": ("", "repositories"), **SHOWN}

        def count(name, n):
            one, several = words[name]
            return f"{n:,} {several if n != 1 else {'repositories': 'repository', 'file-hashes': 'file'}.get(name) or several.removesuffix('es' if several.endswith('sses') else 's')}"
        totals = "".join(f'<li><strong>{len(groups[name]):,}</strong> {count(name, len(groups[name])).split(" ", 1)[1]}</li>' for name in words if groups[name])
        out = ""
        for case, kinds in found.items():
            if not kinds:
                continue
            used = [x for x in self.entries if case in [s["case"] for s in x["seen_in"]]]
            used.sort(key=lambda x: x["id"] != about.get(case, {}).get("picture"))
            look, picture = (used[0]["github_feature"][0], art.DRAWINGS.get(used[0]["id"])) if used else art.THREATS.get(case, ("not-stated", None))
            title = e(self.config["cases"].get(case) or about.get(case, {}).get("title") or self.feed.titles[case])
            links = ", ".join(f'<a href="techniques/{e(x["id"])}.html">{e(x["name"])}</a>' for x in used)
            numbers = ", ".join(count(name, len(rows)) for name, rows in kinds.items() if name != "repositories")
            repositories = f'{len(kinds["repositories"]):,}' if "repositories" in kinds else ""
            rows = [(name, row) for name in SHOWN for row in kinds.get(name, [])]
            out += (f'<li id="{e(case)}"><div class="thumb w w-{e(look)}">{self.picture(picture)}</div><div><h3>{title}</h3>'
                    + (f"<p>{e(about[case]["about"])}</p>" if case in about else "") + '<dl class="facts">'
                    + (f"<div><dt>Techniques</dt><dd>{links}</dd></div>" if links else "")
                    + (f"<div><dt>Repositories</dt><dd>{repositories}</dd></div>" if repositories else "")
                    + f'<div><dt>Analysis</dt><dd><a href="{e(self.case_link(case, "case-page"))}" rel="noopener noreferrer">{e(self.feed.titles[case])}</a></dd></div>'
                    + f'<div><dt>Download</dt><dd><a href="feed/by-case/{e(case)}.csv" download>All indicators as CSV<span class="sr">: {title}</span></a></dd></div></dl>'
                    + (f'<details><summary>{numbers}<span class="sr">: {title}</span></summary>{self.indicator_table(rows, title)}</details>' if rows else "") + "</div></li>")
        return f'<section class="threats"><h2>Threats</h2><ul class="totals">{totals}</ul><ul class="threat-list">{out}</ul></section>'

    def indicator_table(self, rows, title):
        """The indicators of one threat. title: as it stands in the page."""
        noted = any(row["warning"] for _, row in rows)
        dated = any(row["recorded"] for _, row in rows)
        labels = ["Type", "Indicator", "Role", *(["Listed"] if dated else []), *(["Note"] if noted else [])]
        out = ""
        for name, row in rows:
            role = row["role"].replace(f" ({row['warning']})", "").replace(" | ", ", ").replace("; ", ", ")    # the note beside it says that
            cells = [SHOWN[name][0], f'<code>{e(defang(name, row["value"]))}</code>', e(role[:1].upper() + role[1:]), *([e(row["recorded"])] if dated else []), *([e(row["warning"])] if noted else [])]
            out += "<tr>" + "".join(f'<td data-label="{label}"><div>{cell}</div></td>' if cell else "<td></td>" for label, cell in zip(labels, cells)) + "</tr>"
        head = "".join(f'<th scope="col" class="{label.lower()}">{label}</th>' for label in labels)
        return f'<table class="iocs" aria-label="Indicators: {title}"><thead><tr>{head}</tr></thead><tbody>{out}</tbody></table>'

    def misp_page(self):
        """What a browser gets at the MISP feed's address. MISP itself reads manifest.json below it."""
        address = f'{self.config["site_url"]}/feed/misp'
        body = f"""<div class="intro"><h1>MISP feed</h1>
<p>You can add the address below to MISP as a feed, with MISP Feed as the source format.</p></div>
<ul class="feeds"><li><h2>Address</h2><div><code>{e(address)}</code></div></li>
<li><h2>Events</h2><div><p>This is the list of events that MISP reads first.</p><code><a href="manifest.json">manifest.json</a></code></div></li>
<li><h2>Other formats</h2><div><p><a href="../../indicators.html">All feeds</a></p></div></li></ul>"""
        return self.page(f"MISP feed | {self.name}", "The address of the MISP feed.", body, up="../../", current="indicators")

    def all_misp_page(self):
        address = f'{self.config["site_url"]}/feed/all/misp'
        body = f"""<div class="intro"><h1>MISP feed of all indicators</h1>
<p>You can add the address below to MISP as a feed, with MISP Feed as the source format.</p></div>
<ul class="feeds"><li><h2>Address</h2><div><code>{e(address)}</code></div></li>
<li><h2>Events</h2><div><p>This is the list of events that MISP reads first, with one for each type of indicator.</p><code><a href="manifest.json">manifest.json</a></code></div></li>
<li><h2>Other formats</h2><div><p><a href="../../../indicators.html">All feeds</a></p></div></li></ul>"""
        return self.page(f"MISP feed of all indicators | {self.name}", "The address of the MISP feed of all indicators.", body, up="../../../",
                         current="indicators")

    def export(self):
        out, known = [], {x["id"] for x in self.entries}
        for x in self.entries:
            x = dict(x)
            x["url"] = self.address(x)
            x["seen_in"] = [{**s, "url": self.case_link(s["case"], s["source"])} for s in x["seen_in"]]
            if "rules" in x:
                x["rules"] = [{**r, "url": f'{self.config["site_url"]}/rules/{self.rules[r["name"]].name}'} for r in x["rules"]]
            x["related"] = [key for key in x["related"] if key in known]    # an entry that was left out has no page
            if self.detections:
                x["coverage"] = self.coverage(x)
            # These lists stand in the file of the entry, and no page and no export shows them.
            x.pop("honest_lookalikes")
            x.pop("limits")
            x["for_visitors"] = {k: v for k, v in x["for_visitors"].items() if k != "how_to_tell"}
            out.append(x)
        data = {"name": self.name, "about": self.config["tagline"], "count": len(out), "entries": out}
        return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


    def address(self, x):
        """The public address of the page of an entry."""
        return f'{self.config["site_url"]}/techniques/{x["id"]}.html'

    def mapped(self):
        """ATT&CK id -> the entries that name it, for the ids that were compared with the ATT&CK site."""
        found = {}
        for x in self.entries:
            for a in x["attack"]:
                if a["check"] == "checked":
                    found.setdefault(a["id"], []).append(x)
        return dict(sorted(found.items()))

    def layer(self):
        """A layer for the ATT&CK Navigator: each ATT&CK technique that an entry is mapped to, with the names of those entries
        and links to their pages. The score is the number of entries."""
        mapped = self.mapped()
        techniques = [{"techniqueID": key, "score": len(entries), "comment": ", ".join(x["name"] for x in entries),
                       "links": [{"label": x["name"], "url": self.address(x)} for x in entries]} for key, entries in mapped.items()]
        data = {"name": self.name, "versions": {"attack": ATTACK_VERSION, "navigator": NAVIGATOR, "layer": LAYER_FORMAT},
                "domain": "enterprise-attack", "description": self.config["tagline"],
                "layout": {"layout": "side", "showID": True, "showName": True, "expandedSubtechniques": "annotated"},
                "techniques": techniques,
                "gradient": {"colors": ["#ffffff", "#0f5f85"], "minValue": 0, "maxValue": max([2, *(t["score"] for t in techniques)])},
                "links": [{"label": self.config["short_name"], "url": f'{self.config["site_url"]}/'}]}
        return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def render(root=library.ROOT, cases=None, left_out=(), entries_out=(), detections=None):
    """Every file of the site: relative path -> bytes."""
    site = Site(root, cases, left_out, entries_out, detections)
    files = {"index.html": site.index(), "about.html": site.about(), "entries.json": site.export(), ".nojekyll": ""}
    files["contribute.html"] = site.contribute()
    if site.mapped():
        files["attack-layer.json"] = site.layer()
    for x in site.entries:
        files[f'techniques/{x["id"]}.html'] = site.entry(x)
    if site.detections:
        files["coverage.html"] = site.coverage_page()
        files["logs.html"] = site.logs_page()
    for path in site.rules.values():
        files[f"rules/{path.name}"] = path.read_text(encoding="utf-8")
    if site.rules:
        files["rules/index.json"] = site.rules_index()
    if site.feed:
        files["indicators.html"] = site.indicators()
        files["feed/indicators.csv"] = site.feed.csv()
        files["feed/hosts.txt"] = site.feed.hosts()
        files["feed/stix/bundle.json"] = site.feed.stix(site.case_link, site.history)
        files.update({f"feed/misp/{k}": v for k, v in site.feed.misp(site.case_link, site.history).items()})
        files["feed/misp/index.html"] = site.misp_page()
        files["feed/all.csv"] = site.all.csv()
        files["feed/all.json"] = site.all.json()
        files.update({f"feed/by-type/{k}.csv": v for k, v in site.all.by_type().items()})
        files.update({f"feed/by-case/{k}.csv": v for k, v in site.all.by_case().items()})
        files["feed/stix/all.json"] = site.all.stix(site.history)
        files.update({f"feed/all/misp/{k}": v for k, v in site.all.misp(site.history).items()})
        files["feed/all/misp/index.html"] = site.all_misp_page()
    for asset in ("style.css", "theme.js", "icon.svg"):
        files[f"assets/{asset}"] = (root / "site" / asset).read_text(encoding="utf-8")
    files["assets/style.css"] += (root / "site" / "worlds.css").read_text(encoding="utf-8")
    if site.detections:    # the styles of the rules come with the switch, so that nothing of the site changes while it is off
        files["assets/style.css"] += (root / "site" / "detection.css").read_text(encoding="utf-8")
    return {k: v.encode("utf-8") for k, v in files.items()}


def run():
    import check
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--cases", type=pathlib.Path, required=True, help="local checkout of the case repository, with its history")
    parser.add_argument("--out", type=pathlib.Path, required=True, help="folder to write; it must not exist yet")
    args = parser.parse_args()
    found = check.findings(library.ROOT, args.cases)
    if any(found[:3]):
        print("\n".join(found.problems + check.entry_messages(found.entries) + check.rule_messages(found.rules)))
    if found.warnings:
        print("\n".join(["Warnings, which leave nothing out:", *found.warnings]))
    if found.problems or check.crashed(found):
        print("Nothing was written. Fix this and run it again.")
        return 1
    files = render(library.ROOT, args.cases, found.rules, found.entries)
    if not any(name.startswith("techniques/") for name in files):
        print("Nothing was written, because no technique would have a page.")
        return 1
    args.out.mkdir(parents=True)
    for name, data in sorted(files.items()):
        path = args.out / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    print(f"{len(files)} files written to {args.out}")
    if library.settings(library.ROOT)[0].get("show_detections") is True:
        for name, why in tested(library.ROOT, found.rules)[1].items():
            print(f"Not shown: {name if check.RULE_FILE.fullmatch(name) else repr(name)}, because {why}.")
    if found.entries or found.rules:
        print("The entries and rules named above were left out.")
        return RULES_LEFT_OUT
    return WARNED if found.warnings else 0


def main():
    """Build, and never let an error print itself: its text can hold a cell of the data, and the build log is public."""
    try:
        return run()
    except history.WrongHistory as error:
        print(error)
    except Exception as error:
        ours = [f for f in traceback.extract_tb(error.__traceback__) if pathlib.Path(f.filename).resolve().parent == library.ROOT]
        print(f"The website was not built. An error stopped it: {type(error).__name__} at {pathlib.Path(ours[-1].filename).name} line {ours[-1].lineno}.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
