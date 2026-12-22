#!/usr/bin/env python3
"""Write the website from the entries and the public indicators. Same input, same output, byte for byte.

    python3 build.py --cases ../groundwork --out _site

GitHub runs this and serves the result. See .github/workflows/website.yml.
"""
import argparse
import html
import json
import pathlib
import sys

import feed
import library

SLOT_ORDER = ["repository", "account", "package_registry", "network", "endpoint"]

HOOK = ('<svg class="hook" viewBox="0 0 24 36" width="24" height="36" aria-hidden="true" focusable="false">'
        '<path d="M15 2v21a6.5 6.5 0 0 1-13 0v-4l4.5 4" fill="none" stroke="currentColor" stroke-width="2.6" '
        'stroke-linecap="round" stroke-linejoin="round"/><circle cx="15" cy="4" r="2.4" fill="currentColor"/></svg>')


def e(text):
    return html.escape(str(text), quote=True)


def ul(items, cls=""):
    return f'<ul{cls and f" class={chr(34)}{cls}{chr(34)}"}>' + "".join(f"<li>{e(i)}</li>" for i in items) + "</ul>"


class Site:
    def __init__(self, root, cases=None):
        self.config, self.schema, pairs = library.load(root)
        self.feed = feed.Feed(cases, root, self.config["feed_start"]) if cases else None
        self.stages = library.closed_list(self.schema, "stage")
        self.features = library.closed_list(self.schema, "github_feature")
        self.levels = library.closed_list(self.schema, "evidence_level")
        self.targets = library.closed_list(self.schema, "target")
        self.roles = library.closed_list(self.schema, "repository_role")
        self.where = library.closed_list(self.schema, "where")
        self.sources = library.closed_list(self.schema, "source")
        self.slots = {k: v["title"] for k, v in self.schema["properties"]["detection"]["properties"].items()}
        order = list(self.stages)
        self.entries = sorted((x for _, x in pairs), key=lambda x: (order.index(x["stage"][0]), x["name"]))
        self.by_id = {x["id"]: x for x in self.entries}
        self.name = self.config["name"]
        self.used_stages = [s for s in self.stages if any(s in x["stage"] for x in self.entries)]
        self.used_features = [f for f in self.features if any(f in x["github_feature"] for x in self.entries)]

    # --- shared parts

    def page(self, title, description, body, up="", current="", script=""):
        def nav(href, label, key):
            here = ' aria-current="page"' if key == current else ""
            return f'<a href="{up}{href}"{here}>{label}</a>'
        updated = max(x["updated"] for x in self.entries)
        tail = f'<script src="{up}assets/{script}" defer></script>' if script else ""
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
{tail}
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<header class="top wrap">
<a class="brand" href="{up}index.html">{HOOK}<span>{e(self.name)}</span></a>
<nav aria-label="Main">{nav("index.html", "Techniques", "index")}{nav("indicators.html", "Indicators", "indicators") if self.feed else ""}{nav("about.html", "About", "about")}</nav>
</header>
<main id="main" class="wrap" tabindex="-1">
{body}
</main>
<footer class="wrap">
<p>{e(self.config["tagline"])}</p>
<p>Entries last updated {e(updated)}. <a href="{up}entries.json">All entries as JSON</a></p>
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

    def filters_href(self, kind, value, up="../"):
        return f"{up}index.html#{kind}={value}"

    # --- pages

    def index(self):
        def chips(kind, values, names):
            return "".join(
                f'<button type="button" data-kind="{kind}" data-value="{e(v)}" aria-pressed="false" title="{e(names[v][1])}">'
                f"{e(names[v][0])}</button>" for v in values)

        rows = []
        for x in self.entries:
            words = [t for w, t in library.strings(x) if not w.startswith(("references", "earliest", "created", "updated"))]
            words += [self.stages[s][0] for s in x["stage"]] + [self.features[f][0] for f in x["github_feature"]]
            honest = '<span class="flag">Honest repository, abused by others</span>' if x["repository_role"] == "honest" else ""
            facts = (f'<dl class="mini"><div><dt>Stage</dt><dd>{e(", ".join(self.stages[s][0] for s in x["stage"]))}</dd></div>'
                     f'<div><dt>Uses</dt><dd>{e(", ".join(self.features[f][0] for f in x["github_feature"]))}</dd></div></dl>')
            rows.append(
                f'<li class="entry" data-stage="{e(" ".join(x["stage"]))}" data-feature="{e(" ".join(x["github_feature"]))}" '
                f'data-text="{e(" ".join(words).lower().replace("[.]", "."))}">'
                f'<div class="entry-text"><h2><a href="techniques/{e(x["id"])}.html">{e(x["name"])}</a></h2>{honest}'
                f'<p>{e(x["summary"])}</p>{facts}</div>{self.route(x)}</li>')
        latest = (f'<p class="latest"><a href="indicators.html">{self.feed.count} indicators</a> from the same cases, as a MISP feed, '
                  f'a STIX bundle or CSV. Last changed {self.feed.updated:%Y-%m-%d}.</p>\n') if self.feed else ""
        body = f"""<div class="intro">
<h1>How attackers use GitHub to reach people</h1>
<p>{e(self.config["tagline"])} Each page says what a visitor sees, how to spot it and where to report it.</p>
{latest}</div>
<form class="finder" role="search" hidden>
<div class="search"><label for="q">Search the techniques</label>
<input id="q" type="search" autocomplete="off" spellcheck="false" placeholder="Try zip, stars or PyPI"></div>
<fieldset><legend>Stage</legend><div class="chips">{chips("stage", self.used_stages, self.stages)}</div></fieldset>
<fieldset><legend>GitHub feature</legend><div class="chips">{chips("feature", self.used_features, self.features)}</div></fieldset>
</form>
<div class="bar"><p id="count" role="status">{len(self.entries)} techniques</p>
<button type="button" id="clear" hidden>Clear search and filters</button>{self.legend()}</div>
<ul class="entries" id="entries">{"".join(rows)}</ul>
<p id="empty" hidden>No technique matches. Try one word, or clear the filters.</p>"""
        return self.page(f"{self.name}: how attackers use GitHub to reach people", self.config["tagline"], body,
                         current="index", script="app.js")

    def outside(self, r):
        label = f'{e(r["title"])}</a>, {e(r["publisher"])}' if "title" in r else f'{e(r["publisher"])}</a>'
        return (f'<a href="{e(r["url"])}" rel="noopener noreferrer">{label}, '
                f'<time datetime="{e(r["date"])}">{e(r["date"])}</time>')

    def case_link(self, case, source):
        path = "CHANGELOG.md" if source == "corrections-log" else f"cases/{case}/index.md"
        return f'{self.config["cases_url"]}/{path}'

    def basis(self, keys):
        out = []
        for k in keys:
            if k == "corrections-log":
                out.append((self.case_link("", k), "corrections log"))
            elif k == "method":
                out.append((self.config["cases_url"] + "/METHOD.md", "method page"))
            else:
                out.append((self.case_link(k, "case-page"), self.config["cases"][k]))
        return "; ".join(f'<a href="{e(u)}" rel="noopener noreferrer">{e(t)}</a>' for u, t in out)

    def entry(self, x):
        sections = []

        def add(key, title, inner):
            sections.append((key, title, f'<section id="{key}"><h2>{title}</h2>{inner}</section>'))

        add("sees", "What the visitor sees", f'<p>{e(x["what_the_visitor_sees"])}</p>')
        steps = "".join(f"<li>{e(s)}</li>" for s in x["how_it_works"])
        how = f'<ol class="steps">{steps}</ol><p><strong>What is abused.</strong> {e(x["feature_abused"])}</p>'
        if x["variants"]:
            how += f'<h3>Variants</h3>{ul(x["variants"])}'
        add("works", "How it works", how)
        add("met", "If you met one", f'<div class="pair"><div><h3>How to tell</h3>{ul(x["for_visitors"]["how_to_tell"])}</div>'
                                     f'<div><h3>What to do</h3>{ul(x["for_visitors"]["what_to_do"])}</div></div>'
                                     f'<h3>Report it to</h3>{ul(x["report_to"])}')
        det, empty = "", []
        for slot in SLOT_ORDER:
            checks = x["detection"][slot]
            if not checks:
                empty.append(self.slots[slot].replace("Repository", "repository").replace("Package", "package").replace("Network", "network").replace("Device", "device"))
                continue
            items = ""
            for c in checks:
                if c["status"] == "used in cases":
                    note = f'<span class="tried yes">Used in: {self.basis(c["basis"])}</span>'
                else:
                    note = '<span class="tried">Suggested, not tested in the cases</span>'
                items += f'<li>{e(c["look_for"])} {note}</li>'
            det += f'<h3>{e(self.slots[slot])}</h3><ul class="checks">{items}</ul>'
        if empty:
            det += f'<p class="quiet">Nothing specific to this technique for: {e(", ".join(empty))}.</p>'
        add("detect", "How to look for it", det)
        add("honest", "Honest look-alikes", ul(x["honest_lookalikes"]))
        cases = ""
        for s in x["seen_in"]:
            log = ' <span class="quiet">(entry in the corrections log)</span>' if s["source"] == "corrections-log" else ""
            cases += (f'<li><h3><a href="{e(self.case_link(s["case"], s["source"]))}" rel="noopener noreferrer">'
                      f'{e(self.config["cases"][s["case"]])}</a>{log}</h3><p>{e(s["shows"])}</p><p class="quiet">{e(s["dates"])}</p></li>')
        add("seen", "Seen in", f'<ul class="cases">{cases}</ul>')
        add("limits", "What we do not know", ul(x["limits"]))
        r = x["earliest_public_report"]
        if r["status"] == "found":
            part = "It covers part of this technique. " if r["match"] == "part" else ""
            rep = f'<p><strong>Earliest report we found.</strong> {self.outside(r)}. {part}{e(r["note"])}</p>'
        else:
            rep = "<p><strong>Earliest report we found.</strong> Not checked yet.</p>"
        if x["references"]:
            rep += "<h3>Other reports</h3><ul>" + "".join(f'<li>{self.outside(q)}. {e(q["about"])}</li>' for q in x["references"]) + "</ul>"
        add("reports", "Reports by others", rep)
        attack = "".join(f'<li><span class="tid">{e(a["id"])}</span> {e(a["name"])}{"" if a["check"] == "checked" else " (to be checked)"}</li>' for a in x["attack"])
        related = "".join(f'<li><a href="{e(i)}.html">{e(self.by_id[i]["name"])}</a></li>' for i in x["related"])

        def tags(kind, values, names):
            return ", ".join(f'<a href="{e(self.filters_href(kind, v))}">{e(names[v][0])}</a>' for v in values)

        level = self.levels[x["evidence_level"]]
        facts = [("Stage", tags("stage", x["stage"], self.stages)), ("GitHub feature", tags("feature", x["github_feature"], self.features)),
                 ("Aimed at", e(", ".join(self.targets[t][0] for t in x["target"]))),
                 ("Evidence", f'<strong>{e(level[0])}</strong><br>{e(level[1])}')]
        if x["aliases"]:
            facts.append(("Also called", e(", ".join(x["aliases"]))))
        if attack:
            facts.append(("ATT&amp;CK", f'<ul class="plain">{attack}</ul>'))
        facts.append(("Entry", f'{"Draft. " if x["status"] == "draft" else ""}Created <span class="date">{e(x["created"])}</span>, updated <span class="date">{e(x["updated"])}</span>'))
        wide = {"Evidence", "Also called", "ATT&amp;CK", "Entry"}
        dl = "".join(f"<div{' class=wide' if k in wide else ''}><dt>{k}</dt><dd>{v}</dd></div>" for k, v in facts)
        toc = "".join(f'<li><a href="#{k}">{t}</a></li>' for k, t, _ in sections)
        note = (f'<p class="note"><strong>{e(self.roles["honest"][0])}.</strong> {e(self.roles["honest"][1])} '
                "Do not report the project as malicious.</p>") if x["repository_role"] == "honest" else ""
        rel = f'<nav class="related" aria-labelledby="rel"><h2 id="rel">Related techniques</h2><ul>{related}</ul></nav>' if related else ""
        body = f"""<article>
<div class="head"><p class="back"><a href="../index.html">All techniques</a></p>
<h1>{e(x["name"])}</h1>
<p class="lead">{e(x["summary"])}</p>{note}</div>
<div class="panel">{self.route(x, "large")}{self.legend()}</div>
<div class="cols">
<aside aria-label="Facts and contents"><dl class="facts">{dl}</dl>
<nav class="toc" aria-label="On this page"><h2>On this page</h2><ul>{toc}</ul></nav></aside>
<div class="body">{"".join(s for _, _, s in sections)}{rel}</div>
</div>
</article>"""
        return self.page(f'{x["name"]} | {self.name}', x["summary"], body, up="../")

    def about(self):
        def terms(values):
            return '<dl class="terms">' + "".join(f"<div><dt>{e(a)}</dt><dd>{e(b)}</dd></div>" for a, b in values) + "</dl>"
        cases = e(self.config["cases_name"])
        home = e(self.config["cases_url"].split("/blob/")[0])
        suggest = (f'<p><a href="{e(self.config["repository_url"])}" rel="noopener noreferrer">Suggest a change or a new entry on GitHub</a></p>'
                   if self.config["repository_url"] else "")
        body = f"""<div class="intro"><h1>About this library</h1>
<p>It describes the ways attackers use GitHub to reach people. It is written for defenders, for people who review reports, and for anyone who landed on a strange repository.</p></div>
<div class="prose">
<section><h2>What it is</h2>
<p>One page per technique. A technique gets a page when a person, or a tool acting for a person, is reached through a GitHub feature, and at least one public case shows it.</p>
<p>The line drawn on each page shows the steps in order, and where the visitor leaves GitHub.</p>
<h3>Stages</h3>{terms(self.stages.values())}</section>
<section><h2>How the evidence works</h2>
<p>Every page links to the public cases it rests on and says what they do not show. Each page carries one of these levels.</p>
{terms(self.levels.values())}
<p>Each check under "How to look for it" is marked as used in a case or as a suggestion. A suggestion has not been tested in the cases.</p>
<p>"Earliest report we found" means the earliest one in our own search. The search was in English, with one search engine. Older reports may exist. Where a page says "Not checked yet", we have not searched enough to name one.</p>
<p>ATT&amp;CK numbers marked "to be checked" have not been compared with the ATT&amp;CK site.</p></section>
<section><h2>What it is not</h2>
<ul><li>It is not a claim that these techniques are new. Many were reported by others before.</li>
<li>It is not a list of bad accounts. The technique pages name none. The indicators list repositories, and the account behind one can be stolen.</li>
<li>It is not a kit. There are no working commands, and no address of a lure can be clicked.</li>
<li>A match is not proof. Every page lists honest look-alikes.</li></ul></section>
<section id="report"><h2>How to report a lure</h2>
<ol><li>Do not run anything from the page. Do not open its downloads.</li>
<li>Write down the address, the date, and what the page asks people to do.</li>
<li>On GitHub, open the profile of the owner, or the repository, and use GitHub's own option to report abuse.</li>
<li>If the lure leads to another host, report that host to its registrar or hosting provider.</li>
<li>If a package is involved, use the way to report malware that the package store offers.</li>
<li>If the repository is honest and only its instructions are abused, tell the maintainer. Do not report the project as malicious.</li></ol></section>
<section><h2>The {cases} cases</h2>
<p><a href="{home}" rel="noopener noreferrer">{cases}</a> is the public record of the cases. It holds the screenshots, the addresses, the file hashes and the corrections. This library groups what those cases show by technique. If a page here and a case differ, trust the case and tell us.</p>{suggest}</section>
<section><h2>Use the data</h2>
<p><a href="indicators.html">Indicators</a> come as a MISP feed, a STIX 2.1 bundle, CSV and a host list. <a href="entries.json">All techniques as JSON</a>. Addresses in the text are written with brackets around the dot, so they cannot be opened by accident.</p>
<p>You may reuse the text and the data under <a href="https://creativecommons.org/licenses/by/4.0/" rel="noopener noreferrer">CC BY 4.0</a> if you credit {e(self.name)}. The code is under the MIT License.</p></section>
</div>"""
        return self.page(f"About | {self.name}", f"What {self.name} is, how its evidence works and how to report a lure.", body, current="about")

    def indicators(self):
        f, base = self.feed, self.config["site_url"]

        def safe(text):
            return e(text.replace("http", "hxxp", 1).replace(".", "[.]") if text.startswith("http") else text.replace(".", "[.]"))

        def way(title, text, path, folder=""):
            url = f"{base}/{folder or path}"
            return (f'<li><h2>{title}</h2><div><p>{text}</p><code><a href="{e(path)}">{e(url)}</a></code></div>'
                    f'<button type="button" data-copy="{e(url)}" hidden>Copy address</button></li>')
        ways = "".join((
            way("MISP", "In MISP, open Sync Actions, Feeds, Add Feed. Choose the source format MISP Feed and give this address. "
                "Each case is one event that keeps its ID and is updated when the case changes.", "feed/misp/manifest.json", "feed/misp"),
            way("STIX 2.1", "One bundle with a report for each case and the indicators behind it. IDs stay the same from one day to the "
                "next. It is a file to fetch on a schedule. It is not a TAXII server.", "feed/stix/bundle.json"),
            way("CSV", "Every current indicator with its role, case and evidence.", "feed/indicators.csv"),
            way("Host list", "Only the domains and IP addresses marked for detection, one on each line.", "feed/hosts.txt")))
        shown = [r for r in f.rows if r["type"] != "email"]
        mails = len({r["value"] for r in f.rows if r["type"] == "email"})
        shown.sort(key=lambda r: (r["recorded"], r["value"]), reverse=True)
        rows = ""
        for r in shown:
            more = f'<span class="quiet">leads to {safe(r["linked_to"])}</span>' if r["linked_to"] else ""
            text = " ".join((r["value"], r["role"], r["linked_to"], f.titles[r["case"]])).lower()
            rows += (f'<tr data-type="{e(r["type"])}" data-case="{e(r["case"])}" data-text="{e(text)}"><td>{safe(r["value"])}{more}</td>'
                     f'<td>{e(r["role"])}</td><td><a href="{e(self.case_link(r["case"], "case-page"))}" rel="noopener noreferrer">'
                     f'{e(f.titles[r["case"]])}</a></td><td class="date">{e(r["recorded"])}</td></tr>')
        used = {r["type"] for r in shown}
        types = "".join(f'<option value="{k}">{v}</option>' for k, v in feed.TYPES.items() if k in used)
        cases = "".join(f'<option value="{e(k)}">{e(v)}</option>' for k, v in f.titles.items())
        body = f"""<div class="intro"><h1>Indicators</h1>
<p>{f.count} hosts, repositories, e-mail addresses, packages and file hashes from the published {e(self.config["cases_name"])} cases. Last changed {f.updated:%Y-%m-%d}.</p></div>
<ul class="feeds">{ways}</ul>
<div class="prose"><section><h2>Before you block on it</h2>
<ul><li>A repository can belong to a stolen account. Its row says that the repository led to a lure. It does not say who owns it.</li>
<li>The MISP feed marks which rows are meant for detection (<b>to_ids</b>). Hosts that only showed the same page as a known one are in it without that mark. The STIX bundle and the host list leave them out.</li>
<li>The STIX bundle also holds file hashes, packages, smart contracts and a wallet. The MISP feed has them without the detection mark.</li>
<li>{mails} e-mail addresses from commits are in the MISP feed and the CSV and are never marked for detection. They may belong to victims. They are not shown on this page and are not in the STIX bundle.</li>
<li>A withdrawn indicator leaves the CSV, the host list and the STIX bundle. The MISP feed then sends it as deleted, without its value, so that MISP removes it at the next fetch. Other tools may keep what they imported, so compare with the current list from time to time.</li></ul></section></div>
<form class="finder" role="search" hidden>
<div class="search"><label for="q">Search the indicators</label><input id="q" type="search" autocomplete="off" spellcheck="false" placeholder="A domain, repository or hash"></div>
<div><label for="type">Type</label><select id="type"><option value="">All types</option>{types}</select></div>
<div><label for="case">Case</label><select id="case"><option value="">All cases</option>{cases}</select></div>
</form>
<div class="bar"><p id="count" role="status">{len(shown)} indicators</p></div>
<div class="scroll"><table><thead><tr><th scope="col">Indicator</th><th scope="col">Role</th><th scope="col">Case</th><th scope="col">Recorded</th></tr></thead>
<tbody id="rows">{rows}</tbody></table></div>
<button type="button" id="more" hidden>Show more</button>"""
        return self.page(f"Indicators | {self.name}", "Current indicators from the Groundwork cases as a MISP feed, a STIX 2.1 bundle, CSV and a host list.",
                         body, current="indicators", script="feed.js")

    def export(self):
        out = []
        for x in self.entries:
            x = dict(x)
            x["seen_in"] = [{**s, "url": self.case_link(s["case"], s["source"])} for s in x["seen_in"]]
            out.append(x)
        data = {"name": self.name, "about": self.config["tagline"], "count": len(out), "entries": out}
        return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def render(root=library.ROOT, cases=None):
    """Every file of the site: relative path -> bytes."""
    site = Site(root, cases)
    files = {"index.html": site.index(), "about.html": site.about(), "entries.json": site.export(), ".nojekyll": ""}
    for x in site.entries:
        files[f'techniques/{x["id"]}.html'] = site.entry(x)
    if site.feed:
        files["indicators.html"] = site.indicators()
        files["feed/indicators.csv"] = site.feed.csv()
        files["feed/hosts.txt"] = site.feed.hosts()
        files["feed/stix/bundle.json"] = site.feed.stix(site.case_link)
        files.update({f"feed/misp/{k}": v for k, v in site.feed.misp(site.case_link).items()})
    for asset in ("style.css", "app.js", "feed.js", "icon.svg"):
        files[f"assets/{asset}"] = (root / "site" / asset).read_text(encoding="utf-8")
    return {k: v.encode("utf-8") for k, v in files.items()}


def main():
    import check
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--cases", type=pathlib.Path, required=True, help="local checkout of the case repository, with its history")
    parser.add_argument("--out", type=pathlib.Path, required=True, help="folder to write; it must not exist yet")
    args = parser.parse_args()
    problems, _ = check.run(library.ROOT, args.cases)
    if problems:
        print("\n".join(problems))
        print("Nothing was written. Fix the entries and run this again.")
        return 1
    files = render(library.ROOT, args.cases)
    args.out.mkdir(parents=True)
    for name, data in sorted(files.items()):
        path = args.out / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    print(f"{len(files)} files written to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
