# Living off the Hub

**Website: https://scoope3.github.io/living-off-the-hub/**

A library of GitHub lure techniques. The name follows "living off the land", where attackers use tools that are already on a machine. Here they use what GitHub already offers: repositories, stars, forks, releases and Pages.

This is a reference for defenders. It describes the ways attackers use GitHub to reach people: what a visitor sees, how the trick works, how to spot it and where to report it.

These are techniques seen in real attacks, documented from [Groundwork cases](https://github.com/scoope3/groundwork). Many of them were reported by others before. The pages link to those reports where we know them.

## Why it exists

Reports usually describe one campaign. This library sorts the same facts by technique, so that you can recognise the trick when the names and addresses have changed.

## How to read an entry

Each technique is one file in `techniques/`. The website in `docs/` is made from these files.

- **Route.** The steps in order, and where each one happens: on GitHub, outside it, or on the visitor's device.
- **Evidence level.** How far the technique was followed. The three levels are defined in `schema.json` and on the About page.
- **Seen in.** The public cases the entry rests on.
- **Detection.** Each check says whether it was used in a case or is only a suggestion.
- **Honest look-alikes.** Normal projects that look the same. A match is not proof.
- **Limits.** What the cases do not show.

One entry is different. In `unclaimed-package-name` the repository is honest and its instructions are abused by someone else.

## Open the website

The website is at **https://scoope3.github.io/living-off-the-hub/**. It is served by GitHub Pages from `docs/` and loads nothing from other sites.

## Add or change an entry

Read [CONTRIBUTING.md](CONTRIBUTING.md). In short:

```
python3 -m pip install -r requirements.txt
python3 build.py
python3 check.py --cases ../groundwork
```

`--cases` is the path to a local copy of the case repository. The name of this project is one value in `config.yaml`.

## Licence

The text of the library (the entries in `techniques/`, the website in `docs/` and the pages in this folder) is under [CC BY 4.0](LICENSE-TEXT): you may reuse and change it if you credit Living off the Hub. The code (the Python files, `schema.json` and `site/`) is under the [MIT License](LICENSE).
