#!/usr/bin/env python3
"""Take detection rules and their samples from a detections workspace into this library, so that nobody copies them by hand.

    python3 take_rules.py --from ../detections --cases ../groundwork            says what would be taken, and changes nothing
    python3 take_rules.py --from ../detections --cases ../groundwork --write    copies the rules and samples that pass

The workspace has the layout of this library: rules/<name>.yml and tests/samples/<name>.yaml. A rule is taken when check.py has nothing
against it and its samples, and when its tags name its technique (lolhub.<id>) and its case (groundwork.<case>). That is all the
website needs to put the rule on the page of the technique and on the Detection page, so no entry is edited. No file is removed.

A rule with the status experimental can be taken too. The website shows a rule only once its status is test or stable, and only
while show_detections is on in config.yaml. Whether a rule judges its samples the right way is checked by the tests, which need the
libraries in requirements-test.txt: python3 -m unittest discover tests
"""
import argparse
import pathlib
import shutil
import sys
import tempfile

import check
import library

NO_PLACE = "[rule] tags: name the technique as lolhub.<id> and the case as groundwork.<case>"
COPIED = ("techniques", "rules", "templates", "site", "tests/samples")    # what the checks read, beside config.yaml and schema.json


def candidates(source):
    """The rule files of a workspace, and the names in its rules/ that are no rule files."""
    folder = source / "rules"
    paths = sorted(folder.iterdir()) if folder.is_dir() and not folder.is_symlink() else []
    good = [p for p in paths if check.RULE_FILE.fullmatch(p.name) and p.is_file() and not p.is_symlink()]
    return good, [p.name for p in paths if p not in good and p.name != ".DS_Store"]


def judge(source, root, cases=None):
    """What stands against each rule of the workspace: file name -> messages, in the words of check.py. Also what is wrong with the
    library itself, which stops everything. The rules are judged inside a copy of the library, by the checks that a pull request gets."""
    rules, _ = candidates(source)
    with tempfile.TemporaryDirectory() as tmp:
        copy = pathlib.Path(tmp) / "library"
        copy.mkdir()
        for name in ("config.yaml", "schema.json"):
            shutil.copy(root / name, copy / name)
        for name in COPIED:
            if (root / name).is_dir() and not (root / name).is_symlink():
                shutil.copytree(root / name, copy / name, symlinks=True)
        if (root / "internal" / "names.txt").is_file():    # the private list of names that must not be published
            (copy / "internal").mkdir()
            shutil.copy(root / "internal" / "names.txt", copy / "internal" / "names.txt")
        (copy / "rules").mkdir(exist_ok=True)
        (copy / "tests" / "samples").mkdir(parents=True, exist_ok=True)
        for path in rules:
            shutil.copy(path, copy / "rules" / path.name)
            samples = source / "tests" / "samples" / f"{path.stem}.yaml"
            target = copy / "tests" / "samples" / samples.name
            target.unlink(missing_ok=True)    # the samples of an older version say nothing about this one
            if samples.is_file() and not samples.is_symlink():
                shutil.copy(samples, target)
        found = check.findings(copy, cases)
        extra = check.pull_request_problems(copy, cases)
        out = {}
        for path in rules:
            against = list(found.rules.get(path.name, []))
            try:
                places = check.rule_places(library.read_yaml(path))
            except Exception:    # the check above has already said why the file cannot be read
                places = ([], [])
            if not any(places):    # say what is missing, in place of what follows from it
                against = [NO_PLACE if p == "[rule] no entry shows this rule" else p for p in against]
            start = f"rules/{path.name}: "    # what the website build only warns about counts here, as it does in a pull request
            against += [str(w)[len(start):] for w in found.warnings if str(w).startswith(start)]
            start = f"tests/samples/{path.stem}.yaml: "
            against += [f"samples: {p[len(start):]}" for p in extra if p.startswith(start)]
            out[path.name] = against
        return out, [str(p) for p in found.problems]


def place_of(path):
    """A few words on where the website will show a rule that is taken."""
    rule = library.read_yaml(path)
    techniques, cases = check.rule_places(rule)
    shown = "shown once detections are on" if rule.get("status") in check.STATUS_SHOWN else \
        f"not shown until its status is {' or '.join(check.STATUS_SHOWN)}"
    return f"{', '.join(dict.fromkeys(techniques))}; {', '.join(dict.fromkeys(cases))}; status {rule.get('status')}: {shown}"


def copy_in(path, source, root):
    """Copy one rule and its samples into the library. Says whether the rule is new, changed or the same as before."""
    pairs = [(path, root / "rules" / path.name),
             (source / "tests" / "samples" / f"{path.stem}.yaml", root / "tests" / "samples" / f"{path.stem}.yaml")]
    before = [target.read_bytes() if target.is_file() else None for _, target in pairs]
    for origin, target in pairs:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(origin.read_bytes())
    after = [target.read_bytes() for _, target in pairs]
    return "new" if before[0] is None else "same as before" if before == after else "changed"


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--from", dest="source", type=pathlib.Path, required=True, help="the detections workspace, with rules/ and tests/samples/")
    parser.add_argument("--cases", type=pathlib.Path, help="local checkout of the case repository, to check names against the cases")
    parser.add_argument("--write", action="store_true", help="copy the rules and samples that pass; without it nothing is changed")
    parser.add_argument("--root", type=pathlib.Path, default=library.ROOT, help=argparse.SUPPRESS)
    args = parser.parse_args()
    rules, others = candidates(args.source)
    if not rules:
        print(f"No rule files found in {args.source / 'rules'}. Nothing was changed.")
        return 2
    judged, general = judge(args.source, args.root, args.cases)
    if general:
        print("The library itself has problems, so nothing was judged or changed:")
        print("\n".join(f"  {p}" for p in general))
        return 2
    taken = [path for path in rules if not judged[path.name]]
    for path in rules:
        against = judged[path.name]
        if against:
            print(f"refuse  rules/{path.name}")
            print("\n".join(f"          {p if p.isprintable() else ascii(p)}" for p in against))
        elif args.write:
            print(f"taken   rules/{path.name} ({copy_in(path, args.source, args.root)}; {place_of(path)})")
        else:
            print(f"take    rules/{path.name} ({place_of(path)})")
    for name in others:
        print(f"skip    rules/{name if name.isprintable() else ascii(name)}: only files named like some-name.yml are rules")
    refused = len(rules) - len(taken)
    print(f"{len(rules)} rule(s): {len(taken)} {'taken' if args.write else 'can be taken'}, {refused} refused.")
    if not args.cases:
        print("Note: names were not checked against the cases. Give --cases to check them.")
    if not args.write:
        print("Nothing was changed. Add --write to copy the rules and samples that pass.")
    elif taken:
        left = check.run(args.root, args.cases)[0] + check.pull_request_problems(args.root, args.cases)
        if left:
            print("After the copy check.py names these problems:")
            print("\n".join(f"  {p}" for p in left))
            return 1
        print("check.py finds no problems after the copy. Now run the tests: python3 -m unittest discover tests")
    return 1 if refused else 0


if __name__ == "__main__":
    sys.exit(main())
