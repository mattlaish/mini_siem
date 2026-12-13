"""Bounded declarative predicates for the managed detection evaluator."""
import math
from decimal import Decimal, InvalidOperation

OPERATORS = {"eq", "ne", "in", "contains", "starts_with", "gt", "gte", "lt", "lte", "exists"}
NUMERIC = {"gt", "gte", "lt", "lte"}


def _number(value):
    return type(value) is int and abs(value) <= 10**18 or type(value) is float and math.isfinite(value)


def _literal(value):
    return _number(value) or type(value) is bool or (isinstance(value, str) and len(value) <= 256)


def validate(tree, valid_field):
    leaves = 0

    def walk(node, depth):
        nonlocal leaves
        if not isinstance(node, dict) or depth > 4:
            raise ValueError("Rule condition tree exceeds four levels or contains an invalid node")
        keys = set(node)
        if keys in ({"all"}, {"any"}):
            children = next(iter(node.values()))
            if not isinstance(children, list) or not 1 <= len(children) <= 20:
                raise ValueError("ALL or ANY requires 1–20 conditions")
            for child in children:
                walk(child, depth + 1)
            return
        if keys == {"not"}:
            walk(node["not"], depth + 1)
            return
        if keys != {"field", "op", "value"}:
            raise ValueError("Use ALL, ANY, NOT or field/op/value")
        field, op, value = (node[key] for key in ("field", "op", "value"))
        if not isinstance(field, str) or not valid_field(field) or not isinstance(op, str) or op not in OPERATORS:
            raise ValueError("Unsupported rule condition field or operator")
        leaves += 1
        if leaves > 20:
            raise ValueError("A rule can contain at most 20 conditions")
        if op == "exists":
            valid = type(value) is bool
        elif op == "in":
            valid = isinstance(value, list) and 1 <= len(value) <= 20 and all(map(_literal, value))
        elif op in NUMERIC:
            valid = _number(value)
        elif op in {"contains", "starts_with"}:
            valid = isinstance(value, str) and 1 <= len(value) <= 256
        else:
            valid = _literal(value)
        if not valid:
            raise ValueError("Condition value does not match its operator")

    walk(tree, 1)


def _decimal(value):
    if type(value) is bool or not isinstance(value, (int, float, str)):
        return None
    text = str(value)
    if len(text) > 64:
        return None
    try:
        number = Decimal(text)
    except InvalidOperation:
        return None
    return number if number.is_finite() else None


def _equal(actual, wanted):
    if type(wanted) is bool:
        if type(actual) is bool:
            return actual is wanted
        if isinstance(actual, str) and actual.casefold() in {"true", "false"}:
            return (actual.casefold() == "true") is wanted
        return None
    if isinstance(wanted, str):
        return actual.casefold() == wanted.casefold() if isinstance(actual, str) else None
    number = _decimal(actual)
    return None if number is None else number == _decimal(wanted)


def evaluate(node, fields):
    """Three-valued evaluation prevents NOT from turning absent data into a match."""
    if "all" in node:
        values = [evaluate(child, fields) for child in node["all"]]
        return False if False in values else None if None in values else True
    if "any" in node:
        values = [evaluate(child, fields) for child in node["any"]]
        return True if True in values else None if None in values else False
    if "not" in node:
        result = evaluate(node["not"], fields)
        return None if result is None else not result
    key, op, wanted = (node[name] for name in ("field", "op", "value"))
    actual = fields.get(key.casefold() if key.startswith("field.") else key)
    present = actual is not None and actual != ""
    if op == "exists":
        return present is wanted
    if not present:
        return None
    if op in {"eq", "ne"}:
        result = _equal(actual, wanted)
        return result if op == "eq" or result is None else not result
    if op == "in":
        results = [_equal(actual, value) for value in wanted]
        return True if True in results else None if None in results else False
    if op in {"contains", "starts_with"}:
        if not isinstance(actual, str):
            return None
        text, pattern = actual.casefold(), wanted.casefold()
        return pattern in text if op == "contains" else text.startswith(pattern)
    left, right = _decimal(actual), _decimal(wanted)
    if left is None or right is None:
        return None
    if op == "gt":
        return left > right
    if op == "gte":
        return left >= right
    if op == "lt":
        return left < right
    return left <= right
