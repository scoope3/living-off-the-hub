"""Whether a regular expression repeats a part in a way that can take minutes on a short text, such as (\\w+\\s?)+."""
import re

parser, codes = re._parser, re._constants
SIGNS = [chr(i) for i in range(128)] + ["\u00e9"]    # one sign stands for everything outside ASCII
CLASSES = {codes.CATEGORY_DIGIT: r"\d", codes.CATEGORY_NOT_DIGIT: r"\D", codes.CATEGORY_SPACE: r"\s",
           codes.CATEGORY_NOT_SPACE: r"\S", codes.CATEGORY_WORD: r"\w", codes.CATEGORY_NOT_WORD: r"\W"}
REPEATS = (codes.MAX_REPEAT, codes.MIN_REPEAT, codes.POSSESSIVE_REPEAT)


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


def alternatives(body):
    """The alternatives of a repeated part, each a list of (signs, whether the element repeats)."""
    items = list(body)
    while len(items) == 1 and items[0][0] is codes.SUBPATTERN:
        items = list(items[0][1][3])
    choices = items[0][1][1] if len(items) == 1 and items[0][0] is codes.BRANCH else [items]
    out = []
    for choice in choices:
        elements = []
        for op, value in choice:
            varies = False
            if op in REPEATS:
                low, high, inner = value
                if low == 0 or len(inner) != 1:
                    raise Unclear
                varies, (op, value) = low != high, inner[0]
            elements.append((signs(op, value), varies))
        if not elements:
            raise Unclear
        out.append(elements)
    return out


def one_way(body):
    """Whether a text can be split over the rounds of a repeated part in one way only."""
    try:
        choices = alternatives(body)
    except Unclear:
        return False
    starts = set()
    for choice in choices:
        if starts & choice[0][0]:
            return False
        starts |= choice[0][0]
    return not any(varies and here & (choice[i + 1][0] if i + 1 < len(choice) else starts)
                   for choice in choices for i, (here, varies) in enumerate(choice))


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


def unsafe(text):
    return nested(parser.parse(text))
