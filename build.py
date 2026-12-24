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

import feed
import history
import library
import master

RULES_LEFT_OUT = 3    # the exit code when the site was written without some of the entries or rules; the workflow knows it too
SLOT_ORDER = ["repository", "account", "package_registry", "network", "endpoint"]

# The log that a rule needs, by the category in its logsource, and where the checks of each place look.
LOGS = {"ps_script": "PowerShell script-block logs (event 4104)", "process_creation": "Process starts with command lines (Sysmon event 1)",
        "registry_set": "Registry changes (Sysmon event 13)", "file_event": "New files (Sysmon event 11)"}
SOURCES = {"repository": "The repository on GitHub", "account": "The account on GitHub", "package_registry": "The page of the package",
           "network": "DNS, proxy and firewall logs", "endpoint": "Files, settings and logs on the device"}

HOOK = ('<svg class="hook" viewBox="0 0 24 36" width="24" height="36" aria-hidden="true" focusable="false">'
        '<path d="M15 2v21a6.5 6.5 0 0 1-13 0v-4l4.5 4" fill="none" stroke="currentColor" stroke-width="2.6" '
        'stroke-linecap="round" stroke-linejoin="round"/><circle cx="15" cy="4" r="2.4" fill="currentColor"/></svg>')


def e(text):
    return html.escape(str(text), quote=True)


def ul(items, cls=""):
    return f'<ul{cls and f" class={chr(34)}{cls}{chr(34)}"}>' + "".join(f"<li>{e(i)}</li>" for i in items) + "</ul>"


class Site:
    def __init__(self, root, cases=None, left_out=(), entries_out=()):
        """left_out and entries_out: names of files in rules/ and in techniques/ that must not be published."""
        self.config, self.schema, pairs = library.load(root, entries_out)
        self.feed = self.all = None
        if cases:
            self.feed = feed.Feed(history.on_disk(cases))
            self.feed.check()
            self.all = master.Master(self.feed)
            self.all.check()
            self.history = history.History(cases, self.config["feed_start"], self.config["stix_start"])
        self.levels = library.closed_list(self.schema, "evidence_level")
        self.roles = library.closed_list(self.schema, "repository_role")
        self.where = library.closed_list(self.schema, "where")
        self.entries = []
        for _, x in sorted(pairs, key=lambda pair: pair[1]["name"].lower()):
            named = [] if library.from_report(x) else x.get("rules", [])    # only a Groundwork case puts a rule on the site
            kept = [r for r in named if library.rule_path(root, r["name"]).name not in left_out]
            self.entries.append({k: kept if k == "rules" else v for k, v in x.items() if k != "rules" or kept})
        self.name = self.config["name"]
        self.rules = {r["name"]: library.rule_path(root, r["name"]) for x in self.entries for r in x.get("rules", [])}

    # --- shared parts

    def page(self, title, description, body, up="", current=""):
        def nav(href, label, key):
            here = ' aria-current="page"' if key == current else ""
            return f'<a href="{up}{href}"{here}>{label}</a>'
        # The pages in feed/ have the date of the entries with a case, so that no other entry changes anything there.
        updated = max((x["updated"] for x in self.entries if current != "indicators" or not library.from_report(x)), default="")
        brand = " ".join(f"<span>{e(part)}</span>" for part in re.split(r"(?<=:) ", self.name))    # a narrow screen breaks after the colon
        return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta name="referrer" content="no-referrer">
<title>{e(title)}</title>
<meta name="description" content="{e(description)}">
<link rel="icon" href="{up}assets/icon.svg" type="image/svg+xml">
<link rel="stylesheet" href="{up}assets/style.css">
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<header class="top wrap">
<a class="brand" href="{up}index.html">{HOOK}<span>{brand}</span></a>
<nav aria-label="Main">{nav("index.html", "Techniques", "index")}{nav("coverage.html", "Coverage", "coverage")}{nav("indicators.html", "Feeds", "indicators") if self.feed else ""}{nav("contribute.html", "Contribute", "contribute")}{nav("about.html", "About", "about")}</nav>
</header>
<main id="main" class="wrap" tabindex="-1">
{body}
</main>
<footer class="wrap">
<p>{e(updated and f"Last updated {updated}")}</p>
</footer>
</body>
</html>
"""

    def route(self, entry, cls=""):
        items = []
        for step in entry["route"]:
            mark = HOOK if step["where"] == "device" else '<span class="dot" aria-hidden="true"></span>'
            items.append(f'<li class="on-{e(step["where"])}">{mark}<span class="step">{e(step["step"])}'
                         f'<span class="sr"> ({e(self.where[step["where"]][0].lower())})</span></span></li>')
        return f'<ol class="route {cls}" aria-label="The steps, in order">{"".join(items)}</ol>'

    def legend(self):
        items = "".join(
            f'<li class="on-{k}">{HOOK if k == "device" else "<span class=dot></span>"}{e(v[0])}</li>'
            for k, v in self.where.items())
        return f'<ul class="legend" aria-label="What the marks mean">{items}</ul>'

    # --- pages

    def index(self):
        rows = "".join(
            f'<li class="entry"><h2><a href="techniques/{e(x["id"])}.html">{e(x["name"])}</a></h2>'
            f'<div><p>{e(x["summary"])}</p>{self.report_label(x)}</div></li>' for x in self.entries)
        body = f"""<div class="intro">
<h1>Techniques</h1></div>
<ul class="entries">{rows}</ul>"""
        return self.page(f"{self.name} | GitHub abuse techniques for defenders", self.config["tagline"], body, current="index")

    def report_label(self, x, link=False):
        """The label of an entry that rests on a public report. Every other entry has none."""
        if not library.from_report(x):
            return ""
        label = e(library.closed_list(self.schema, "evidence_source")["public-report"][0])
        return f'<p class="note">{label}: {self.outside(x["references"][0])}</p>' if link else f'<p class="quiet">{label}</p>'

    def outside(self, r):
        when = f'<time datetime="{e(r["date"])}">{e(r["date"])}</time>'
        label = f'{e(r["title"])}</a>, {e(r["publisher"])}, {when}' if "title" in r else f'{e(r["publisher"])}, {when}</a>'
        return f'<a href="{e(r["url"])}" rel="noopener noreferrer">{label}'

    def case_link(self, case, source):
        path = "CHANGELOG.md" if source == "corrections-log" else f"cases/{case}/index.md"
        return f'{self.config["cases_url"]}/{path}'

    def rule(self, r):
        path = self.rules[r["name"]]
        title = e(library.read_yaml(path)["title"])
        return (f'<h3>{title}</h3><p>{e(r["about"])}</p>'
                f'<details><summary>Show the rule<span class="sr">: {title}</span></summary>'
                f'<pre tabindex="0" role="region" aria-label="{title}"><code>{e(path.read_text(encoding="utf-8"))}</code></pre></details>'
                f'<p><a href="../rules/{e(path.name)}" download>Download this Sigma rule</a></p>')

    def entry(self, x):
        sections = []

        def add(title, inner):
            sections.append(f"<section><h2>{title}</h2>{inner}</section>")

        add("The instructions" if x["repository_role"] == "honest" else "The lure", f'<p>{e(x["what_the_visitor_sees"])}</p>')
        how = f'<ol class="steps">{"".join(f"<li>{e(s)}</li>" for s in x["how_it_works"])}</ol>'
        if x["variants"]:
            how += f'<h3>Variants</h3>{ul(x["variants"])}'
        add("The attack", how)
        seen = "".join(
            f'<li><p>{e(s["shows"])}</p><p class="quiet">{e(s["dates"])}, <a href="{e(self.case_link(s["case"], s["source"]))}" '
            f'rel="noopener noreferrer">{e("corrections log" if s["source"] == "corrections-log" else self.config["cases"][s["case"]])}'
            f'</a></p></li>' for s in x["seen_in"])
        if seen:
            add("Sightings", f'<ul class="cases">{seen}</ul>')
        checks = [c["look_for"] for slot in SLOT_ORDER for c in x["detection"][slot]]
        look = f"<h3>Checks</h3>{ul(checks)}" if checks else ""
        add("Detection", f'{ul(x["for_visitors"]["how_to_tell"])}{look}<h3>Look-alikes</h3>{ul(x["honest_lookalikes"])}')
        if x.get("rules"):
            add("Rules", "".join(self.rule(r) for r in x["rules"]))
        add("Coverage", self.entry_coverage(x))
        add("Defense", f'{ul(x["for_visitors"]["what_to_do"])}{self.prevention(x)}<h3>Reporting</h3>{ul(x["report_to"])}')
        level = "" if library.from_report(x) else f'<p>{e(self.levels[x["evidence_level"]][1])}</p>'
        add("Unknowns", f'{level}{ul(x["limits"])}')
        first = x["earliest_public_report"]
        reports = ([first] if first["status"] == "found" else []) + x["references"]
        if reports:
            add("Related reports", "<ul>" + "".join(f"<li>{self.outside(r)}</li>" for r in reports) + "</ul>")
        attack = ", ".join(f'{e(a["id"])} {e(a["name"])}{"" if a["check"] == "checked" else " (to be checked)"}' for a in x["attack"])
        attack = f'<p class="quiet">ATT&amp;CK: {attack}</p>' if attack else ""
        note = f'<p class="note">{e(self.roles["honest"][1])}</p>' if x["repository_role"] == "honest" else ""
        known = f'<p class="quiet known">Also called: {e(", ".join(x["aliases"]))}</p>' if x["aliases"] else ""
        body = f"""<article>
<div class="head"><p class="back"><a href="../index.html">All techniques</a></p>
<h1>{e(x["name"])}</h1>
<p class="lead">{e(x["summary"])}</p>{known}{self.report_label(x, link=True)}{note}</div>
<div class="panel">{self.route(x, "large")}{self.legend()}</div>
<div class="body">{"".join(sections)}{attack}</div>
</article>"""
        return self.page(f'{x["name"]} | {self.name}', x["summary"], body, up="../")

    # --- coverage

    def coverage(self, x):
        """How many checks an entry has for each place, and how many rules."""
        count = {slot: {"seen_in_cases": sum(c["status"] == "seen in cases" for c in x["detection"][slot]),
                        "suggested": sum(c["status"] == "suggested" for c in x["detection"][slot])} for slot in SLOT_ORDER}
        return {**count, "rules": len(x.get("rules", [])), "on_device": self.on_device(x)}

    def on_device(self, x):
        """Whether a step of the technique takes place on the device, or may do so because it is not known."""
        return any(step["where"] in ("device", "unknown") for step in x["route"])

    def cell(self, x, slot):
        """What a table says about the checks for one place."""
        n = self.coverage(x)[slot]
        parts = [f'{n["seen_in_cases"]} seen'] * bool(n["seen_in_cases"]) + [f'{n["suggested"]} suggested'] * bool(n["suggested"])
        return ", ".join(parts) or ("gap" if slot != "endpoint" or self.on_device(x) else "none")

    def rule_cell(self, x):
        return str(len(x["rules"])) if "rules" in x else "gap" if self.on_device(x) else "none"

    def table(self, caption, heads, rows):
        """A table whose rows become blocks on a narrow screen. The roles keep it a table for a screen reader there."""
        def cell(head, text):
            quiet = ' class="gap"' if text in ("gap", "none") else ""
            return f'<td role="cell"{quiet}><span class="label" aria-hidden="true">{e(head)}</span><span>{e(text)}</span></td>'
        top = "".join(f'<th role="columnheader" scope="col">{e(h)}</th>' for h in heads)
        body = "".join(f'<tr role="row"><th role="rowheader" scope="row">{name}</th>{"".join(map(cell, heads[1:], cells))}</tr>' for name, cells in rows)
        return (f'<table class="coverage" role="table"><caption class="sr">{e(caption)}</caption><thead role="rowgroup"><tr role="row">{top}</tr></thead>'
                f'<tbody role="rowgroup">{body}</tbody></table>')

    def log_sources(self, x):
        """The logs that the rules of an entry need, each once."""
        found = [library.read_yaml(self.rules[r["name"]])["logsource"] for r in x.get("rules", [])]
        return list(dict.fromkeys(LOGS.get(s.get("category"), s.get("category") or s.get("service") or s["product"]) for s in found))

    def entry_coverage(self, x):
        places = self.schema["properties"]["detection"]["properties"]
        rows = [(e(places[slot]["title"]), (self.cell(x, slot), SOURCES[slot])) for slot in SLOT_ORDER if any(self.coverage(x)[slot].values())]
        text = self.table("Checks for this technique by place", ("Place", "Checks", "Where to look"), rows)
        gaps = [places[slot]["title"] for slot in SLOT_ORDER if self.cell(x, slot) == "gap"]
        if gaps:
            text += f'<p>No checks yet: {e(", ".join(gaps))}.</p>'
        if "rules" in x:
            text += f'<p>Logs needed for the Sigma rules:</p>{ul(self.log_sources(x))}'
        elif self.on_device(x):
            text += "<p>There is no Sigma rule yet.</p>"
        else:
            text += "<p>The technique itself takes place off the device, so it has no Sigma rule of its own.</p>"
        return text

    def prevention(self, x):
        advice = [p["advice"] for p in x.get("prevention", [])]
        return f"<h3>For organisations</h3>{ul(advice)}" if advice else ""

    def coverage_page(self):
        places = self.schema["properties"]["detection"]["properties"]
        link = lambda x: f'<a href="techniques/{e(x["id"])}.html">{e(x["name"])}</a>'
        rows = [(link(x) + self.report_label(x), [*(self.cell(x, slot) for slot in SLOT_ORDER), self.rule_cell(x)]) for x in self.entries]
        table = self.table("Checks and Sigma rules for each technique", ("Technique", *(places[s]["title"] for s in SLOT_ORDER), "Sigma rules"), rows)
        rules = ""
        for name, path in self.rules.items():
            users = [x for x in self.entries if name in [r["name"] for r in x.get("rules", [])]]
            rule = library.read_yaml(path)
            logs = self.log_sources({"rules": [{"name": name}]})[0]
            rules += (f'<li><h3>{e(rule["title"])}</h3><p>{", ".join(map(link, users))}</p><p class="quiet">Needs: {e(logs)}. Level: {e(rule["level"])}.</p>'
                      f'<p><a href="rules/{e(path.name)}" download>Download<span class="sr"> the rule {e(rule["title"])}</span></a></p></li>')
        rules = f'<section><h2>Sigma rules</h2><ul class="rules">{rules}</ul></section>' if rules else ""
        feeds = ('<section><h2>Indicators</h2><p>The hosts, files, packages and repositories from the cases are in the '
                 '<a href="indicators.html">feeds</a>.</p></section>') if self.feed else ""
        body = f"""<div class="intro"><h1>Coverage</h1>
<p>The table counts the checks and Sigma rules for each technique.</p></div>
<dl class="terms"><div><dt>Seen</dt><dd>A published case describes this sign, from a run or from code that was read.</dd></div>
<div><dt>Suggested</dt><dd>The cases did not test this check.</dd></div>
<div><dt>Gap</dt><dd>There is nothing yet.</dd></div>
<div><dt>None</dt><dd>The technique itself takes place off the device.</dd></div></dl>
{table}
<div class="prose">{rules}{feeds}</div>"""
        return self.page(f"Coverage | {self.name}", "Which checks and Sigma rules exist for each technique, and where the gaps are.", body, current="coverage")

    # --- other pages

    def about(self):
        cases = e(self.config["cases_name"])
        home = e(self.config["cases_url"].split("/blob/")[0])
        body = f"""<div class="intro"><h1>About</h1>
<p>LOLHub is a framework for defenders. It describes the techniques attackers use on GitHub, with ways to detect and prevent them, and feeds of the indicators. New techniques, detection rules and fixes from the community are welcome. The evidence, screenshots and corrections are in the <a href="{home}" rel="noopener noreferrer">{cases} cases</a>.</p></div>
<div class="prose">
<section id="report"><h2>Reporting</h2>
<ol><li>Don't run anything from the page, and don't open its downloads.</li>
<li>Write down the address, the date, and what the page asks you to do.</li>
<li>Use GitHub's own option to report abuse, on the repository or on the owner's profile.</li>
<li>If it leads to another host or to a package, report that to the hosting provider or the package store too.</li>
<li>If the repository is honest and only its instructions are abused, tell the maintainer.</li></ol></section>
<section><h2>Reuse</h2>
<p>The text and the data are under <a href="https://creativecommons.org/licenses/by/4.0/" rel="noopener noreferrer">CC BY 4.0</a> with credit to {e(self.config["short_name"])}, and the code is under the MIT License. You can also get the techniques <a href="entries.json">as JSON</a>, and if something should be different, you can <a href="contribute.html">suggest a change</a>.</p></section>
</div>"""
        return self.page(f"About | {self.name}", f"What {self.config['short_name']} is and how to report a lure.", body, current="about")

    def contribute(self):
        repo = e(self.config["repository_url"])
        label = e(library.closed_list(self.schema, "evidence_source")["public-report"][0])

        def link(path, text):
            return f'<a href="{repo}/{path}" rel="noopener noreferrer">{text}</a>'

        def way(title, text, form, action):
            return f'<li><h2>{title}</h2><div><p>{text}</p><p>{link(f"issues/new?template={form}.yml", action)}</p></div></li>'
        ways = (
            way("Technique", "A way of abusing GitHub that is not listed yet. It needs a public report or a Groundwork case as its source.",
                "technique", "Open the technique form"),
            way("Detection rule", "A new Sigma rule for a technique with a Groundwork case, or a better version of a rule.", "rule", "Open the rule form"),
            way("Correction", "A mistake in a text, a link or an ATT&amp;CK number.", "correction", "Open the correction form"),
            way("False positive", "A rule, a check or an indicator that matches something harmless.", "correction", "Open the false positive form"))
        private = f'<a href="{repo}/security/advisories/new" rel="noopener noreferrer">private report</a>'
        body = f"""<div class="intro"><h1>Contribute</h1>
<p>Send a technique, a detection rule, a correction or a false positive with a form on GitHub. You need a GitHub account, and everything in a form is public.</p></div>
<ul class="feeds" aria-label="What to send">{"".join(ways)}</ul>
<div class="prose">
<section><h2>Leave out</h2>
<ul><li>Live addresses. Write example[.]com. Only the link to a public report stays as it is.</li>
<li>Commands that can be run. Describe what they do.</li>
<li>Files, samples and stolen data.</li>
<li>Names, account names and e-mail addresses of possible victims. If a correction is about one of these, send it as a {private}.</li></ul></section>
<section><h2>Pull requests</h2>
<ol><li>For a technique, copy the {link("blob/main/templates/technique.yaml", "template")} into techniques/ and fill it in. For a rule, add a Sigma file to rules/.</li>
<li>Run check.py. It names what is missing or not allowed.</li>
<li>Open a pull request. {link("blob/main/CONTRIBUTING.md", "CONTRIBUTING.md")} has the commands and the rules.</li></ol></section>
<section><h2>Checks</h2>
<ul><li>Every pull request is checked for missing fields, live addresses, commands and names.</li>
<li>A person reads every change before it goes on the site.</li>
<li>A technique without a Groundwork case gets the label “{label}”.</li>
<li>The feeds hold only indicators from the Groundwork cases. Addresses sent here are not added.</li></ul></section>
<section><h2>Abuse and vulnerabilities</h2>
<p>Don't post these here. <a href="about.html#report">Report a malicious repository or account</a> to GitHub, and send a vulnerability in GitHub to its <a href="https://bounty.github.com/" rel="noopener noreferrer">bug bounty program</a>. Send a vulnerability in LOLHub itself as a {private}.</p></section>
</div>"""
        return self.page(f"Contribute | {self.name}", "How to send a technique, a detection rule, a correction or a false positive.", body, current="contribute")

    def indicators(self):
        """The addresses of the feeds. The indicators themselves are only in the feeds."""
        base = self.config["site_url"]

        def way(title, text, path, folder=""):
            text = f"<p>{text}</p>" if text else ""
            return (f'<li><h3>{title}</h3><div>{text}<code><a href="{e(path)}">{e(f"{base}/{folder or path}")}</a></code></div></li>')

        def part(title, text, ways):
            return f'<section><h2>{title}</h2><p>{text}</p>\n<ul class="feeds">{"".join(ways)}</ul></section>'
        rows = self.all.groups
        owners = sum(bool(r["owner_email"]) for r in rows["repositories"])
        notes = {"repositories": "Some of these repositories may belong to victims." + (f" For {owners} of the {len(rows['repositories'])} the file also has the owner's e-mail address, which may belong to a victim too." if owners else ""),
                 "email-addresses": "These come from commits that GitHub links to the owner of a lure repository, so any of them may belong to a victim."}
        for name in rows:
            if quiet := sum(r["warning"] == master.NO_DETECTION for r in rows[name]):
                text = ("Don't use any of these for detection. The warning column in the file says the same." if quiet == len(rows[name]) else
                        f"The warning column shows which {quiet} of these {len(rows[name])} you shouldn't use for detection.")
                notes[name] = " ".join(filter(None, (notes.get(name), text)))
        parts = (
            part("All indicators", f"This list has every current indicator, {self.feed.count} in total, and each one appears only once.", (
                way("CSV", "This is the whole list in one table, with the cases each indicator comes from. Check the warning column before you use it for detection, because the e-mail addresses may belong to victims and some other rows are not for detection.", "feed/all.csv"),
                way("STIX 2.1", "This is the same list as a single STIX file. Anything in it without a detection pattern is context and not for detection, and that includes all of the e-mail addresses because they may belong to victims.", "feed/stix/all.json"),
                way("MISP", "Add this to your MISP server if you want one event for each type of indicator. Pick this feed or the one by case, not both, because they hold the same indicators. "
                    "Don't import the STIX files into MISP, because importing one again won't update or withdraw anything there.",
                    "feed/all/misp/manifest.json", "feed/all/misp"),
                way("Host list", "This file has only the domains and IP addresses that are marked for detection, with one on each line.", "feed/hosts.txt"))),
            part("By type", "This is the same list split into smaller CSV files, in case you only need one kind of indicator.", (
                way(f"{title} ({len(rows[name])})", notes.get(name), f"feed/by-type/{name}.csv") for name, title in master.GROUPS.items() if rows[name])),
            part("By case", "These are the same indicators again, sorted by the case they belong to.", (
                way("MISP", "Add this to your MISP server if you would rather have one event for each case.", "feed/misp/manifest.json", "feed/misp"),
                way("STIX 2.1", "This is a single STIX file with a report for each case, and it holds only the indicators marked as malicious.", "feed/stix/bundle.json"),
                way("CSV", "This table has one row for each indicator in each case, so the same indicator can show up more than once.", "feed/indicators.csv"))))
        body = f"""<div class="intro"><h1>Feeds</h1>
<p>These are the indicators behind the techniques, in formats you can load into your own tools. Last changed on {self.history.updated}.</p></div>
{"".join(parts)}"""
        return self.page(f"Feeds | {self.name}", "All indicators behind the techniques as CSV, STIX 2.1, a MISP feed and a host list, by type and by case.",
                         body, current="indicators")

    def misp_page(self):
        """What a browser gets at the MISP feed's address. MISP itself reads manifest.json below it."""
        address = f'{self.config["site_url"]}/feed/misp'
        body = f"""<div class="intro"><h1>MISP feed</h1>
<p>You can add the address below to MISP as a feed, with MISP Feed as the source format.</p></div>
<ul class="feeds"><li><h2>Address</h2><div><code>{e(address)}</code></div></li>
<li><h2>Events</h2><div><p>This is the list of events that MISP reads first.</p><code><a href="manifest.json">manifest.json</a></code></div></li>
<li><h2>Other formats</h2><div><p><a href="../../indicators.html">STIX 2.1, CSV and a host list</a></p></div></li></ul>"""
        return self.page(f"MISP feed | {self.name}", "The address of the MISP feed.", body, up="../../", current="indicators")

    def all_misp_page(self):
        address = f'{self.config["site_url"]}/feed/all/misp'
        body = f"""<div class="intro"><h1>MISP feed of all indicators</h1>
<p>You can add the address below to MISP as a feed, with MISP Feed as the source format. Pick this feed or the <a href="../../misp/index.html">feed by case</a>, not both, because they hold the same indicators.</p></div>
<ul class="feeds"><li><h2>Address</h2><div><code>{e(address)}</code></div></li>
<li><h2>Events</h2><div><p>This is the list of events that MISP reads first, with one for each type of indicator.</p><code><a href="manifest.json">manifest.json</a></code></div></li>
<li><h2>Other formats</h2><div><p><a href="../../../indicators.html">STIX 2.1, CSV and a host list</a></p></div></li></ul>"""
        return self.page(f"MISP feed of all indicators | {self.name}", "The address of the MISP feed of all indicators.", body, up="../../../",
                         current="indicators")

    def export(self):
        out, known = [], {x["id"] for x in self.entries}
        for x in self.entries:
            x = dict(x)
            x["seen_in"] = [{**s, "url": self.case_link(s["case"], s["source"])} for s in x["seen_in"]]
            if "rules" in x:
                x["rules"] = [{**r, "url": f'{self.config["site_url"]}/rules/{self.rules[r["name"]].name}'} for r in x["rules"]]
            x["related"] = [key for key in x["related"] if key in known]    # an entry that was left out has no page
            x["coverage"] = self.coverage(x)
            out.append(x)
        data = {"name": self.name, "about": self.config["tagline"], "count": len(out), "entries": out}
        return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def render(root=library.ROOT, cases=None, left_out=(), entries_out=()):
    """Every file of the site: relative path -> bytes."""
    site = Site(root, cases, left_out, entries_out)
    files = {"index.html": site.index(), "about.html": site.about(), "entries.json": site.export(), ".nojekyll": ""}
    files["contribute.html"] = site.contribute()
    for x in site.entries:
        files[f'techniques/{x["id"]}.html'] = site.entry(x)
    files["coverage.html"] = site.coverage_page()
    for path in site.rules.values():
        files[f"rules/{path.name}"] = path.read_text(encoding="utf-8")
    if site.feed:
        files["indicators.html"] = site.indicators()
        files["feed/indicators.csv"] = site.feed.csv()
        files["feed/hosts.txt"] = site.feed.hosts()
        files["feed/stix/bundle.json"] = site.feed.stix(site.case_link, site.history)
        files.update({f"feed/misp/{k}": v for k, v in site.feed.misp(site.case_link, site.history).items()})
        files["feed/misp/index.html"] = site.misp_page()
        files["feed/all.csv"] = site.all.csv()
        files.update({f"feed/by-type/{k}.csv": v for k, v in site.all.by_type().items()})
        files["feed/stix/all.json"] = site.all.stix(site.history)
        files.update({f"feed/all/misp/{k}": v for k, v in site.all.misp(site.history).items()})
        files["feed/all/misp/index.html"] = site.all_misp_page()
    for asset in ("style.css", "icon.svg"):
        files[f"assets/{asset}"] = (root / "site" / asset).read_text(encoding="utf-8")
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
    if found.problems:
        print("Nothing was written. Fix this and run it again.")
        return 1
    files = render(library.ROOT, args.cases, found.rules, found.entries)
    args.out.mkdir(parents=True)
    for name, data in sorted(files.items()):
        path = args.out / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    print(f"{len(files)} files written to {args.out}")
    if found.entries or found.rules:
        print("The entries and rules named above were left out.")
        return RULES_LEFT_OUT
    return 0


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
