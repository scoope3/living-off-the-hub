#!/usr/bin/env python3
"""May the newest release in feed.py go out? Its time must be later than every time the live feeds have sent, and not in the future.

    python3 format_time.py FOLDER

FOLDER is a complete copy of the live folder "feed": both STIX bundles, both MISP manifests and all their events, where the website has them.
Run this directly before the push, with a new copy, and again if the push is delayed: the website is built every hour, and each build
can send a newer time.
"""
import json
import pathlib
import sys
import time

import feed


def times(data):
    """Every time in a MISP event, a MISP manifest or a STIX bundle, as Unix time."""
    if isinstance(data, list):
        for item in data:
            yield from times(item)
    elif isinstance(data, dict):
        for key, value in data.items():
            if key in ("timestamp", "publish_timestamp"):
                yield int(value)
            elif key == "modified":
                yield feed.datetime.fromisoformat(value).timestamp()
            else:
                yield from times(value)


def main(folder):
    paths = [pathlib.Path(folder, name) for name in ("stix/bundle.json", "stix/all.json", "misp/manifest.json", "all/misp/manifest.json")]
    paths += [path.parent / f"{key}.json" for path in paths[2:] if path.is_file() for key in json.loads(path.read_text(encoding="utf-8"))]
    found = [list(times(json.loads(path.read_text(encoding="utf-8")))) if path.is_file() else [] for path in paths]
    if missing := [path.relative_to(folder).as_posix() for path, some in zip(paths, found) if not some]:
        print(f"The copy of the live feeds is not complete. Missing or without a time: {', '.join(missing)}")
        return 1
    newest, (ours, _) = max(map(max, found)), feed.RELEASES[-1]
    answer = ("NOT later. Raise it." if feed.unix(ours) <= newest else "later, but in the FUTURE. Lower it or wait." if feed.unix(ours) > time.time()
              else "later. Good.")
    print(f"{len(paths)} files, the newest time is {feed.moment(newest)}. The release time {ours} is {answer}")
    return 0 if answer.endswith("Good.") else 1


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1]))
