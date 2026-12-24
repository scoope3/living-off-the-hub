"""Whether a regular expression repeats a part in a way that can take minutes on a short text, such as (\\w+\\s?)+,
or holds many repeats that can share one text in very many ways, such as \\w*\\w*\\w*\\w*."""
import functools
import itertools
import math
import re
import typing

parser, codes = re._parser, re._constants
# The signs that stand for all signs: Latin letters, dashes and quotation marks, and from the rest a letter, a digit, a space and another sign for each
# part of Unicode. A pattern that names a sign outside them cannot be followed.
SIGNS = [*map(chr, range(256)), *map(chr, range(0x2000, 0x2070)),
         *"\u0436\u0660\u3000\u3001\u4e00\uff10\uffff\U0001d7ce\U0001f600\U00020000\U0010ffff"]
EVERY = frozenset(SIGNS)
CLASSES = {codes.CATEGORY_DIGIT: r"\d", codes.CATEGORY_NOT_DIGIT: r"\D", codes.CATEGORY_SPACE: r"\s",
           codes.CATEGORY_NOT_SPACE: r"\S", codes.CATEGORY_WORD: r"\w", codes.CATEGORY_NOT_WORD: r"\W"}
REPEATS = (codes.MAX_REPEAT, codes.MIN_REPEAT, codes.POSSESSIVE_REPEAT)
CHOICES = 32            # alternatives of one repeated part that are followed
LONG = 100              # the signs of a short text: no repeat can take more of them
STEPS = 40_000_000      # steps through such a text, about half a second
ROWS = 64               # rows of repeats that are followed on their own
NESTED = "repeats a part that repeats itself, which can take minutes on a short text"
CROWDED = ("holds several repeats that can share one text in many ways, which can take very long on a long text. "
           "To look for several words, list them under contains|all")


class Unclear(Exception):
    """A repeated part that this check cannot follow. It counts as unsafe."""


def signs(op, value):
    """The signs that one element can match, in both cases."""
    named = [value] if op in (codes.LITERAL, codes.NOT_LITERAL) else value if op is codes.RANGE else []
    if not EVERY.issuperset(map(chr, named)):
        raise Unclear
    if op is codes.LITERAL:
        found = {chr(value)}
    elif op is codes.NOT_LITERAL:
        found = set(SIGNS) - {chr(value)}
    elif op is codes.ANY:
        found = set(SIGNS)
    elif op is codes.CATEGORY:
        found = {s for s in SIGNS if re.match(CLASSES[value], s)}
    elif op is codes.RANGE:
        found = {s for s in SIGNS if value[0] <= ord(s) <= value[1]}
    elif op is codes.IN:
        negated = value[0][0] is codes.NEGATE
        found = set().union(*(signs(*part) for part in value[negated:]))
        found = set(SIGNS) - found if negated else found
    else:
        raise Unclear
    return {c for s in found for c in (s, s.lower(), s.upper())}


def sequences(items):
    """Every way through a part without repeats of groups, each a list of (signs, whether the element varies, whether it may be absent)."""
    out = [[]]
    for op, value in items:
        if op is codes.SUBPATTERN:
            found = sequences(value[3])
        elif op is codes.BRANCH:
            found = [way for branch in value[1] for way in sequences(branch)]
        elif op in REPEATS:
            low, high, inner = value
            if len(inner) != 1:
                raise Unclear
            if low != high:
                found = [[(signs(*inner[0]), True, low == 0)]]
            elif low <= LONG:    # a fixed count stands for that many signs, one after the other
                found = [[(signs(*inner[0]), False, False)] * low]
            else:
                raise Unclear
        else:
            found = [[(signs(op, value), False, False)]]
        if len(out) * len(found) > CHOICES:
            raise Unclear
        out = [before + after for before in out for after in found]
    return out


def starts(elements):
    """The signs that can come first, and whether all of the elements may be absent."""
    found = set()
    for here, _, absent in elements:
        found |= here
        if not absent:
            return found, False
    return found, True


def apart(one, other):
    """Whether no text can begin both of two alternatives."""
    for i, (a, b) in enumerate(zip(one, other)):
        if a[1] or b[1]:
            (here, empty), (there, also_empty) = starts(one[i:]), starts(other[i:])
            return not (empty or also_empty or here & there)
        if not a[0] & b[0]:
            return True
    return False


def one_way(body):
    """Whether a text can be split over the rounds of a repeated part in one way only."""
    try:
        choices = sequences(body)
    except Unclear:
        return False
    if any(starts(choice)[1] for choice in choices) or not all(apart(*pair) for pair in itertools.combinations(choices, 2)):
        return False
    rounds = set().union(*(starts(choice)[0] for choice in choices))
    for choice in choices:
        for i, (here, varies, _) in enumerate(choice):
            after, ends = starts(choice[i + 1:])
            if varies and here & (after | rounds if ends else after):
                return False
    return True


def simple(tree):
    """Whether a repeated part is one sign."""
    return len(tree) == 1 and tree[0][0] in (codes.LITERAL, codes.NOT_LITERAL, codes.ANY, codes.IN)


def nested(tree):
    """Whether any repeated part of a parsed expression is unsafe."""
    for op, value in tree:
        if op in REPEATS and value[1] > 1 and not simple(value[2]):
            if not one_way(value[2]):
                return True
        if any(map(nested, parts(value))):
            return True
    return False


def parts(value):
    """The parsed expressions inside the value of an element."""
    if isinstance(value, parser.SubPattern):
        yield value
    elif isinstance(value, (tuple, list)):
        for item in value:
            yield from parts(item)


def every_sign(tree):
    """All signs that a parsed expression can match. An element that this check does not know counts as every sign."""
    found = set()
    for op, value in tree:
        inside = list(parts(value))
        if inside:
            found = found.union(*map(every_sign, inside))
        elif op is not codes.AT:
            try:
                found |= signs(op, value)
            except Unclear:
                found |= EVERY
    return frozenset(found)


class Rest(typing.NamedTuple):
    """What a place in an expression is followed by. At first that is the end of the text, because some tools want a pattern to reach it."""
    word: tuple = ()            # the signs of each element that has to come next, up to the first that varies
    first: frozenset = frozenset()    # the signs that can come next, if there is no such element
    rows: tuple = (((), 1),)    # each row of repeats that can multiply their steps, see steps()

    def heads(self):
        return self.word or (self.first,)

    def open(self):
        """The same after an element that this check does not follow."""
        return self._replace(word=(), first=EVERY)


def before(tree, rest):
    """What the start of a part of an expression is followed by, from what comes after the part."""
    for op, value in reversed(tree):
        if op is codes.SUBPATTERN:
            if value[1] & re.ASCII:
                raise Unclear
            rest = before(value[3], rest)
        elif op is codes.ATOMIC_GROUP:
            rest = before(value, rest)
        elif op is codes.BRANCH:
            rest = either([before(branch, rest) for branch in value[1]])
        elif op is codes.GROUPREF_EXISTS:
            rest = either([rest, *(before(part, rest) for part in parts(value))])
        elif op in REPEATS and value[1] == 1 and not simple(value[2]):
            taken = before(value[2], rest)
            rest = taken if value[0] else either([taken, rest])
        elif op in REPEATS:
            rest = repeated(*value, rest)
        elif op is codes.AT and value in (codes.AT_END, codes.AT_END_STRING):
            rest = rest._replace(word=(), first=frozenset("\n"))
        elif op in (codes.AT, codes.ASSERT, codes.ASSERT_NOT):
            if any(map(crowded, parts(value))):
                raise Unclear
            rest = rest if rest.word or rest.first else rest.open()
        elif op in (codes.LITERAL, codes.NOT_LITERAL, codes.ANY, codes.IN):
            rest = rest._replace(word=(every_sign([(op, value)]), *rest.word)[:LONG])
        else:
            rest = rest.open()
    return rest


def repeated(low, high, inner, rest):
    """The same for a repeat. It has a choice only where it can match what follows it, up to the next place where that can begin. Each
    way to reach it also costs a walk over all it can match."""
    here, heads, rows = every_sign(inner), rest.heads(), rest.rows
    if low == high and simple(inner):
        return rest._replace(word=((here,) * min(low, LONG) + rest.word)[:LONG])
    if low != high:
        step = next((n for n in range(1, len(heads)) if all(a & b for a, b in zip(heads, heads[n:]))), len(heads))
        between = tuple(here & head for head in heads[:step])
        walk = longer((((), 1),), (here,), high - low)
        rows = few((longer(rows, between, high - low) if all(between) else rows) + walk)
    word = (here,) * min(low, LONG) if simple(inner) else ()
    return Rest(word, here | heads[0], rows)


def longer(rows, between, most):
    """Rows with one more repeat, which can end in several places with these signs between two of them."""
    if most + 1 >= LONG:
        return tuple(((between, *row), times) for row, times in rows)
    return tuple((row, times * (most // len(between) + 1)) for row, times in rows)


def few(rows):
    """The rows without those that hold nothing new. Of too many, the worst of each length stays, and can meet the signs of all."""
    rows = tuple(dict.fromkeys(rows))
    if len(rows) <= ROWS:
        return rows
    every = frozenset().union(*(signs for row, _ in rows for part in row for signs in part))
    worst = {}
    for row in sorted(rows, key=steps):
        worst[len(row[0])] = row
    return tuple((tuple(tuple(signs | every for signs in part) for part in row), times) for row, times in worst.values())


def either(rests):
    """The same for alternatives. Those that one text can begin are tried one after the other."""
    clash = sum(any(one is not other and all(a & b for a, b in zip(one.heads(), other.heads())) for other in rests) for one in rests)
    return Rest(tuple(frozenset().union(*signs) for signs in zip(*(rest.word for rest in rests))),
                frozenset().union(*(rest.heads()[0] for rest in rests)),
                few(tuple((row, times * max(1, clash)) for rest in rests for row, times in rest.rows)))


@functools.lru_cache(maxsize=4096)
def meet(one, other):
    """Whether one text can hold the places of two repeats again and again."""
    length = math.lcm(len(one), len(other))
    return any(all(one[i % len(one)] & other[(i + shift) % len(other)] for i in range(length)) for shift in range(len(other)))


@functools.lru_cache(maxsize=4096)
def shared(parts):
    """About how many steps repeats take that follow each other in a short text. Those that can meet share the same places in order, the others
    each need a piece of the text. What stands behind a repeat only once also takes its piece."""
    left, parts, groups = LONG, sorted(parts, key=len), []
    while len(parts[-1]) * len(parts) > left:
        left -= len(parts.pop())
        if left <= 0 or not parts:
            return 1
    for part in sorted(parts, key=lambda part: sum(map(len, part)) / len(part)):    # the pickiest first
        met = [group for group in groups if all(meet(part, other) for other in group)]
        if met:
            max(met, key=len).append(part)
        else:
            groups.append([part])
    return math.prod(left / len(part) / len(parts) for part in parts) * math.prod(len(g) ** len(g) / math.factorial(len(g)) for g in groups)


def steps(row):
    """The most steps of any repeats that follow each other in a row, with the ways of the short ones and of the alternatives. A row holds for each
    long repeat the signs between two places where it can end. The count stops above the limit."""
    parts, times = row
    most = times
    for end in range(1, len(parts) + 1):
        for start in range(end):
            most = max(most, times * shared(parts[start:end]))
            if most > STEPS:
                return most
    return most


def crowded(tree):
    """Whether the repeats of an expression can take too many steps together. The search begins at each place of a text, like one more repeat.
    A repeat at the very end takes what is there."""
    items = list(tree)
    if items and items[-1][0] in REPEATS:
        op, (low, _, inner) = items[-1]
        items[-1] = op, (low, low, inner)
    start = repeated(0, LONG, [(codes.ANY, None)], before(items, Rest()))
    return any(steps(row) > STEPS for row in start.rows)


def unsafe(text):
    """What is wrong with a pattern, or nothing."""
    tree = parser.parse(text)
    if nested(tree):
        return NESTED
    try:
        return CROWDED if tree.state.flags & re.ASCII or crowded(tree) else ""
    except Unclear:
        return CROWDED
