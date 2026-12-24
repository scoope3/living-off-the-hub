"""Whether a regular expression repeats a part in a way that can take minutes on a short text, such as (\\w+\\s?)+,
or holds many repeats side by side that share signs, such as \\w*\\w*\\w*\\w*."""
import itertools
import math
import re

parser, codes = re._parser, re._constants
SIGNS = [chr(i) for i in range(128)] + ["\u00e9"]    # one sign stands for everything outside ASCII
CLASSES = {codes.CATEGORY_DIGIT: r"\d", codes.CATEGORY_NOT_DIGIT: r"\D", codes.CATEGORY_SPACE: r"\s",
           codes.CATEGORY_NOT_SPACE: r"\S", codes.CATEGORY_WORD: r"\w", codes.CATEGORY_NOT_WORD: r"\W"}
REPEATS = (codes.MAX_REPEAT, codes.MIN_REPEAT, codes.POSSESSIVE_REPEAT)
CHOICES = 32            # alternatives of one repeated part that are followed
LONG = 100              # the signs of a short text: no repeat can take more of them
WAYS = 1_000_000        # ways to share such a text between repeats side by side


class Unclear(Exception):
    """A repeated part that this check cannot follow. It counts as unsafe."""


def signs(op, value):
    """The signs that one element can match, in both cases."""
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


def nested(tree):
    """Whether any repeated part of a parsed expression is unsafe."""
    for op, value in tree:
        if op in REPEATS and value[1] > 1 and not (len(value[2]) == 1 and value[2][0][0] in (codes.LITERAL, codes.NOT_LITERAL, codes.ANY, codes.IN)):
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
                found |= set(SIGNS)
    return found


def crowded(tree, chain, absent=False):
    """The repeats that still share signs after this part of an expression, each (signs, lengths), or None if there are too many.
    A sign that has to be there and that none of them matches ends their row."""
    for op, value in tree:
        if op is codes.SUBPATTERN:
            chain = crowded(value[3], chain, absent)
        elif op is codes.BRANCH:
            ends = [crowded(branch, chain, absent) for branch in value[1]]
            chain = None if None in ends else max(ends, key=ways)
        elif op in REPEATS and value[1] == 1:
            low, _, inner = value
            before = len(chain)
            after = crowded(inner, chain, absent or low == 0)
            if low == 0 and after is not None and len(after) == before:    # nothing inside varies, so the part itself does
                after = after + [(every_sign(inner), 2)]
            chain = after
        elif op in REPEATS or op is not codes.AT:
            inside = list(parts(value))
            here = set().union(*map(every_sign, inside)) if inside else every_sign([(op, value)])
            low, high = value[:2] if op in REPEATS else (1, 1)
            if inside and any(crowded(part, []) is None for part in inside):
                return None
            if op in (codes.ASSERT, codes.ASSERT_NOT):
                continue
            if low and not absent and not any(here & other for other, _ in chain):
                chain = []
            if low != high:
                chain = chain + [(here, min(high - low + 1, LONG))]
        if chain is None or ways(chain) > WAYS:
            return None
    return chain


def ways(chain):
    """About how many ways a short text can be shared between these repeats. The long ones have to share its signs in order."""
    return math.prod(length for _, length in chain) // math.factorial(sum(length == LONG for _, length in chain))


def unsafe(text):
    tree = parser.parse(text)
    return nested(tree) or crowded(tree, []) is None
