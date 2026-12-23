#!/usr/bin/env python3
"""Is FORMAT_TIME in feed.py later than every time the live feeds have sent? Run this just before the push of a new format.

    python3 format_time.py FOLDER

FOLDER holds a copy of the live feed files, the MISP events and the STIX bundles, in any folders below it.
"""
import json
import pathlib
import sys
from datetime import datetime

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
                yield datetime.fromisoformat(value).timestamp()
            else:
                yield from times(value)


def main(folder):
    found = {path: list(times(json.loads(path.read_text(encoding="utf-8")))) for path in sorted(pathlib.Path(folder).rglob("*.json"))}
    stix = [t for path, some in found.items() if path.parent.name == "stix" for t in some]
    misp = [t for path, some in found.items() if path.parent.name == "misp" for t in some]
    if not stix or not misp:
        print("The folder needs the folders stix and misp of the live feeds, with their files.")
        return 1
    newest, ours = max(stix + misp), datetime.fromisoformat(feed.FORMAT_TIME).timestamp()
    good = ours > newest
    print(f"{len(stix)} STIX and {len(misp)} MISP times, the newest is {feed.moment(newest)}. "
          f"FORMAT_TIME {feed.FORMAT_TIME} is {'later. Good.' if good else 'NOT later. Raise it.'}")
    return 0 if good else 1


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1]))
