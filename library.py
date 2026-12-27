"""Shared loading code for check.py and build.py."""
import json
import pathlib
import re

import yaml

ROOT = pathlib.Path(__file__).resolve().parent


class StrictLoader(yaml.SafeLoader):
    """Safe YAML that rejects a repeated key and an alias, and leaves dates as text."""

    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):    # a few of them can stand for millions of texts
            raise yaml.composer.ComposerError(None, None, "an alias (*) is not allowed", self.peek_event().start_mark)
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        seen = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=True)
            if key in seen:
                raise yaml.constructor.ConstructorError(
                    None, None, f"key {key!r} appears twice", key_node.start_mark)
            seen.add(key)
        return super().construct_mapping(node, deep)


StrictLoader.yaml_implicit_resolvers = {
    char: [(tag, rx) for tag, rx in pairs if tag != "tag:yaml.org,2002:timestamp"]
    for char, pairs in yaml.SafeLoader.yaml_implicit_resolvers.items()
}


def read_yaml(path):
    data = yaml.load(path.read_text(encoding="utf-8"), Loader=StrictLoader)
    repr(data)    # a ValueError for a number with too many digits to be written, and not later in a message about it
    return data


def read_entry(path):
    """One entry. What is wrong with the YAML is said with the line."""
    try:
        return read_yaml(path)
    except yaml.MarkedYAMLError as error:
        line = f"line {error.problem_mark.line + 1}: " if error.problem_mark else ""
        raise ValueError(f"{line}{error.problem}") from None
    except Exception as error:    # a tag such as !!int raises errors of its own kind for an odd value
        raise ValueError(f"{type(error).__name__}, this is not plain YAML text") from None


def from_report(entry):
    """Whether an entry rests on a public report and not on a Groundwork case."""
    return "evidence_source" in entry


def rule_path(root, name):
    return root / "rules" / f"{name}.yml"


def settings(root=ROOT):
    """Return config and schema."""
    return read_yaml(root / "config.yaml"), json.loads((root / "schema.json").read_text(encoding="utf-8"))


def load(root=ROOT, left_out=()):
    """Return config, schema and a sorted list of (path, entry). left_out: names of files in techniques/ to pass over."""
    paths = sorted(p for p in (root / "techniques").glob("*.yaml") if p.name not in left_out)
    return *settings(root), [(p, read_entry(p)) for p in paths]


def closed_list(schema, name):
    """The values of a closed list, in order: id -> (label, meaning)."""
    return {o["const"]: (o["title"], o["description"]) for o in schema["$defs"][name]["oneOf"]}


TYPES = {"string": str, "array": list, "object": dict, "integer": int}
KNOWN = {"$schema", "$defs", "$ref", "title", "description", "type", "const", "enum", "oneOf", "pattern",
         "minLength", "maxLength", "minimum", "items", "minItems", "maxItems", "uniqueItems", "properties", "required",
         "additionalProperties"}


def validate(value, rule, schema, where=""):
    """Check a value against the part of JSON Schema that schema.json uses. Yields messages."""
    unknown = set(rule) - KNOWN
    if unknown:
        raise ValueError(f"schema.json uses {sorted(unknown)}, which this check does not know")
    if "$ref" in rule:
        yield from validate(value, schema["$defs"][rule["$ref"].rsplit("/", 1)[1]], schema, where)
        return
    if "oneOf" in rule:
        results = [list(validate(value, option, schema, where)) for option in rule["oneOf"]]
        if sum(not r for r in results) != 1:
            allowed = [o["const"] for o in rule["oneOf"] if "const" in o]
            yield f"{where}: {value!r} is not in the closed list {allowed}" if allowed else \
                f"{where}: fits none of the allowed forms ({min(results, key=len)[0]})"
        return
    if "const" in rule and value != rule["const"]:
        yield f"{where}: must be {rule['const']!r}"
        return
    if "enum" in rule and value not in rule["enum"]:
        yield f"{where}: {value!r} is not in the closed list {rule['enum']}"
    if "type" in rule and (not isinstance(value, TYPES[rule["type"]]) or isinstance(value, bool)):    # True is a number to Python
        yield f"{where}: must be of type {rule['type']}, not {type(value).__name__}"
        return
    if isinstance(value, int) and value < rule.get("minimum", value):
        yield f"{where}: is below {rule['minimum']}"
    if isinstance(value, str):
        if "pattern" in rule and not re.search(rule["pattern"], value):
            yield f"{where}: {value!r} does not have the right form"
        if len(value.strip()) < rule.get("minLength", 0):
            yield f"{where}: is empty"
        if len(value) > rule.get("maxLength", len(value)):
            yield f"{where}: is longer than {rule['maxLength']} characters"
    if isinstance(value, list):
        if len(value) < rule.get("minItems", 0):
            yield f"{where}: needs at least {rule['minItems']} item(s)"
        if len(value) > rule.get("maxItems", len(value)):
            yield f"{where}: has more than {rule['maxItems']} items"
        if rule.get("uniqueItems") and any(item in value[:i] for i, item in enumerate(value)):
            yield f"{where}: holds the same item twice"
        for i, item in enumerate(value):
            yield from validate(item, rule.get("items", {}), schema, f"{where}[{i + 1}]")
    if isinstance(value, dict):
        props = rule.get("properties", {})
        for key in rule.get("required", []):
            if key not in value:
                yield f"{where}: field {key!r} is missing"
        for key, item in value.items():
            if key in props:
                yield from validate(item, props[key], schema, f"{where}.{key}" if where else key)
            elif rule.get("additionalProperties") is False:
                yield f"{where}: field {key!r} is not known"


def strings(value, where=""):
    """Every text value in an entry with the place it sits."""
    if isinstance(value, str):
        yield where, value
    elif isinstance(value, list):
        for i, item in enumerate(value):
            yield from strings(item, f"{where}[{i + 1}]")
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from strings(item, f"{where}.{key}" if where else str(key))
