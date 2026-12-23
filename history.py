"""When each thing in the feeds last changed, and what was withdrawn, from every commit of the case repository."""
import re
import subprocess
from collections import Counter
from types import SimpleNamespace

import feed
import master

FILES = re.compile(r"cases/[^/]+/(?:(?:indicators|files)\.csv|index\.md)|feed/[^/]+\.(?:stix2|misp)\.json")
FORMAT_STAMP = int(feed.datetime.fromisoformat(feed.FORMAT_TIME).timestamp())
UNREADABLE = (LookupError, TypeError, ValueError, AttributeError, feed.csv.Error)


class ShallowClone(Exception):
    """Its text is our own and may stand in the public build log."""


def on_disk(cases):
    paths = [p for pattern in ("cases/*/*", "feed/*") for p in cases.glob(pattern)]
    named = {p.relative_to(cases).as_posix(): p for p in paths}
    return {name: feed.parse(name, p.read_bytes()) for name, p in named.items() if FILES.fullmatch(name)}


def sent(files):
    """key -> what the feeds hold when the case repository is in this state."""
    source = feed.Feed(files)
    return source.sent() | master.Master(source).sent()


def new_id(first, times_left):
    """STIX allows no later version of a revoked object, so an indicator that returns gets an id of its own."""
    return f"indicator--{feed.key_of(first, str(times_left))}" if times_left else first


class History:
    def __init__(self, cases, feed_start, stix_start):
        if feed.git(cases, "rev-parse", "--is-shallow-repository").strip() != "false":
            raise ShallowClone("The website was not built. The clone of the case repository is shallow, and the times in the feeds need its whole "
                               "history. Clone it again without --depth.")
        self.cases, self.feed_start, self.stix_start = cases, feed_start, stix_start
        self.listed = set()  # what the MISP feeds have held since feed_start
        log = [line.split() for line in feed.git(cases, "rev-list", "--topo-order", "--reverse", "--parents", "--timestamp", "HEAD").splitlines()]
        children, states = Counter(p for _, _, *parents in log for p in parents), {}
        with subprocess.Popen(["git", "-C", str(cases), "cat-file", "--batch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as self.pipe:
            for stamp, commit, *parents in log:
                states[commit] = self.step([states[p] for p in parents], int(stamp), self.blobs(commit))
                children.subtract(parents)
                for done in {p for p in parents if not children[p]}:
                    del states[done]
        last = states[log[-1][1]]
        self.sent = sent(on_disk(cases))
        self.changed, self.left = self.compare([last], last.clock + 1, self.sent)  # differs only when somebody builds with changes they did not commit
        self.listed |= {k for k in self.sent if k[0] in ("misp", "all")}
        self.updated = feed.moment(int(feed.git(cases, "log", "-1", "--format=%ct", "--", "cases", "feed")))[:10]

    def blobs(self, commit):
        """path -> blob id"""
        entries = (e.split("\t", 1) for e in feed.git(self.cases, "ls-tree", "-rz", commit, "--", "cases", "feed").split("\0") if e)
        return {path: meta.split()[2] for meta, path in entries if FILES.fullmatch(path)}

    def read(self, path, blob):
        self.pipe.stdin.write(f"{blob}\n".encode())
        self.pipe.stdin.flush()
        size = int(self.pipe.stdout.readline().split()[2])
        return feed.parse(path, self.pipe.stdout.read(size + 1)[:-1])

    def step(self, parents, stamp, blobs):
        """The state of the feeds after a commit. Its clock is later than that of every commit before it, whatever its own date says."""
        clock = max([stamp, *(p.clock + 1 for p in parents)])
        before = parents[0] if parents else SimpleNamespace(blobs={}, files={}, sent={})
        files, now = before.files, before.sent
        if blobs != before.blobs:
            try:
                files = {path: before.files[path] if path in before.files and before.blobs.get(path) == blob else self.read(path, blob)
                         for path, blob in blobs.items()}
                now = sent(files)
            except UNREADABLE:  # no website was built from such a commit, so the feeds stayed as they were
                files, blobs = before.files, before.blobs
        changed, left = self.compare(parents, clock, now)
        return SimpleNamespace(clock=clock, blobs=blobs, files=files, sent=now, changed=changed, left=left)

    def compare(self, parents, clock, now):
        """What is known after a commit: key -> time of its last change, and STIX id -> when the indicator left, with two times of its object."""
        changed = {}
        for parent in parents:
            for key, stamp in parent.changed.items():
                changed[key] = max(changed.get(key, 0), stamp)
        for old in [p.sent for p in parents] or [{}]:
            changed |= {k: clock for k in old.keys() | now.keys() if old.get(k) != now.get(k)}
            if clock > self.feed_start:
                self.listed |= {k for k in old.keys() | now.keys() if k[0] in ("misp", "all")}
        left = {}
        for key in {("stix", i) for p in parents for i in p.left} | {k for p in parents for k in p.sent.keys() - now.keys() if k[0] == "stix"}:
            known = [p.left.get(key[1], ()) for p in parents]
            live = [(len(times), p) for times, p in zip(known, parents) if key in p.sent]  # how often it had left where it is still sent
            times = []
            for n in range(max(map(len, known))):
                entry = max(x[n] for x in known if len(x) > n)
                # Two branches: where one changed the object after the other withdrew it, it is withdrawn now.
                late = any(m == n and p.changed[key] >= entry[0] for m, p in live)
                times.append((clock, *entry[1:]) if late else entry)
            item = next((p.sent[key] for m, p in live if m == len(times)), None)
            if item and key not in now and clock > self.stix_start:
                times.append((clock, item["created"], item["valid_from"]))
            if times:
                left[key[1]] = tuple(times)
        return changed, left

    def time(self, *key):
        return max(self.changed[key], FORMAT_STAMP)

    def created(self, case):
        """When the first commit of a case was made."""
        times = feed.git(self.cases, "log", "--format=%ct", "--", f"cases/{case}").split()
        if not times:
            raise ValueError(f"no commit found for case {case}")
        return int(times[-1])

    def events(self, name):
        return {k[1] for k in self.listed if k[0] == name}

    def attributes(self, name, event):
        """The attributes of an event. MISP keeps what a feed stops sending, so a withdrawn one is sent as deleted, without its value."""
        gone = sorted(k for k in self.listed - self.sent.keys() if k[:2] == (name, event))
        found = [item for key, item in self.sent.items() if key[:2] == (name, event)]
        found += [{"uuid": k[2], "type": "other", "category": "Other", "value": "deleted", "to_ids": False, "deleted": True,
                   "comment": "Withdrawn", "distribution": "5"} for k in gone]
        return [{**item, "timestamp": str(self.time(name, event, item["uuid"]))} for item in found]

    def indicator(self, first):
        item = self.sent["stix", first]
        return {**item, "id": new_id(first, len(self.left.get(first, ()))), "modified": max(item["modified"], feed.moment(self.time("stix", first)))}

    def revoked(self):
        """The indicators that left, without their values. Such an object never changes again."""
        return [{"type": "indicator", "spec_version": "2.1", "id": new_id(first, n), "created": created, "modified": feed.moment(clock), "revoked": True,
                 "name": "Withdrawn", "pattern": "[x-groundwork:value = 'withdrawn']", "pattern_type": "stix", "valid_from": valid_from}
                for first, times in sorted(self.left.items()) for n, (clock, created, valid_from) in enumerate(times)]
