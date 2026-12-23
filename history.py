"""When each thing in the feeds last changed, and what was withdrawn, from every commit of the case repository."""
import re
import subprocess
from collections import Counter
from types import SimpleNamespace

import feed
import master

FILES = re.compile(r"cases/[^/]+/(?:(?:indicators|files)\.csv|index\.md)|feed/[^/]+\.(?:stix2|misp)\.json")
UNREADABLE = (LookupError, TypeError, ValueError, AttributeError, RecursionError, feed.csv.Error)


class WrongHistory(Exception):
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
    """STIX allows no later version of a revoked object, so what returns gets an id of its own."""
    return f"{first.split('--')[0]}--{feed.key_of(first, str(times_left))}" if times_left else first


def with_ancestors(release, log):
    """The commits that were in the case repository at a release."""
    found = {release}
    for _, commit, *parents in reversed(log):  # each commit comes before its parents
        if commit in found:
            found.update(parents)
    if release not in {commit for _, commit, *_ in log}:
        raise WrongHistory("The website was not built. A release in feed.py names a commit that is not in the history of the case repository.")
    return found


class History:
    def __init__(self, cases, feed_start, stix_start):
        if feed.git(cases, "rev-parse", "--is-shallow-repository").strip() != "false":
            raise WrongHistory("The website was not built. The clone of the case repository is shallow, and the times in the feeds need its whole "
                               "history. Clone it again without --depth.")
        self.cases, self.feed_start, self.stix_start = cases, feed_start, stix_start
        self.listed = set()  # what the MISP feeds have held since feed_start
        log = [line.split() for line in feed.git(cases, "rev-list", "--topo-order", "--reverse", "--parents", "--timestamp", "HEAD").splitlines()]
        self.newest = log[-1][1]
        self.releases = [(feed.unix(time), with_ancestors(commit, log)) for time, commit in feed.RELEASES]
        self.floor = max(time for time, _ in self.releases)
        children, states = Counter(p for _, _, *parents in log for p in parents), {}
        with subprocess.Popen(["git", "-C", str(cases), "cat-file", "--batch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL) as self.pipe:
            for stamp, commit, *parents in log:
                states[commit] = self.step([states[p] for p in parents], int(stamp), commit)
                children.subtract(parents)
                for done in {p for p in parents if not children[p]}:
                    del states[done]
        last = states[self.newest]
        self.sent = sent(on_disk(cases))
        # This differs only when somebody builds with changes they did not commit.
        self.changed, self.left = self.compare([last], self.clock([last], 0, None), self.sent)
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

    def clock(self, parents, stamp, commit):
        """The time of a commit. It is later than that of every commit before it, and than each release the commit was not part of, whatever
        its own date says. So a new release changes no time of an earlier commit."""
        return max([stamp, *(p.clock + 1 for p in parents), *(time + 1 for time, known in self.releases if commit not in known)])

    def step(self, parents, stamp, commit):
        """The state of the feeds after a commit."""
        clock = self.clock(parents, stamp, commit)
        before = parents[0] if parents else SimpleNamespace(blobs={}, files={}, sent={})
        blobs, files, now = before.blobs, before.files, before.sent
        try:
            if (found := self.blobs(commit)) != blobs:
                read = {path: files[path] if path in files and blobs.get(path) == blob else self.read(path, blob) for path, blob in found.items()}
                blobs, files, now = found, read, sent(read)
        except UNREADABLE:  # no website was built from such a commit, so the feeds stayed as they were
            if commit == self.newest:
                raise
        changed, left = self.compare(parents, clock, now)
        return SimpleNamespace(clock=clock, blobs=blobs, files=files, sent=now, changed=changed, left=left)

    def compare(self, parents, clock, now):
        """What is known after a commit: key -> time of its last change, and STIX id -> each time the object left, with what it was."""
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
                entry = max((x[n] for x in known if len(x) > n), key=lambda x: x[0])
                # Two branches: where one changed the object after the other withdrew it, it is withdrawn now.
                late = any(m == n and p.changed[key] >= entry[0] for m, p in live)
                times.append((clock, entry[1]) if late else entry)
            item = next((p.sent[key] for m, p in live if m == len(times)), None)
            if item and key not in now and clock > self.stix_start:
                times.append((clock, item))
            if times:
                left[key[1]] = tuple(times)
        return changed, left

    def time(self, *key):
        return max(self.changed[key], self.floor)

    def created(self, case):
        """When the first commit of a case was made."""
        times = feed.git(self.cases, "log", "--format=%ct", "--", f"cases/{case}").split()
        if not times:
            raise ValueError(f"no commit found for case {case}")
        return int(times[-1])

    def events(self, name):
        return {k[1] for k in self.listed if k[0] == name}

    def attributes(self, name, event):
        """The attributes of an event. MISP keeps what a feed stops sending, so a withdrawn one is sent as deleted, without its value.
        It has the newest time of the event, so that it also reaches a subscriber who changed the copy after the withdrawal."""
        gone = sorted(k for k in self.listed - self.sent.keys() if k[:2] == (name, event))
        found = [item for key, item in self.sent.items() if key[:2] == (name, event)]
        found += [{"uuid": k[2], "type": "other", "category": "Other", "value": "deleted", "to_ids": False, "deleted": True,
                   "comment": "Withdrawn", "distribution": "5"} for k in gone]
        times = {item["uuid"]: self.time(name, event, item["uuid"]) for item in found}
        return [{**item, "timestamp": str(max(times.values()) if item["deleted"] else times[item["uuid"]])} for item in found]

    def id(self, first):
        return new_id(first, len(self.left.get(first, ())))

    def indicator(self, first):
        item = self.sent["stix", first]
        return {**item, "id": self.id(first), "modified": max(item["modified"], feed.moment(self.time("stix", first)))}

    def revoked(self):
        """The indicators and reports that left, without their values and titles. Such an object never changes again."""
        found = []
        for first, n, clock, item in ((first, n, *entry) for first, times in sorted(self.left.items()) for n, entry in enumerate(times)):
            kind = first.split("--")[0]
            if kind == "report":
                created = feed.moment(self.created(item["case"]))
                more = {"report_types": ["indicator"], "published": created, "object_refs": item["object_refs"]}
            else:
                created = item["created"]
                more = {"pattern": "[x-groundwork:value = 'withdrawn']", "pattern_type": "stix", "valid_from": item["valid_from"]}
            found.append({"type": kind, "spec_version": "2.1", "id": new_id(first, n), "created": created, "modified": feed.moment(clock),
                          "revoked": True, "name": "Withdrawn", **more})
        return found
