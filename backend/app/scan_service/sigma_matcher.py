"""Evaluate Sigma rules against one event (a dict of Sysmon field name -> value).

Replaces ``sigma-rule-matcher`` 0.1.0, which could not load 7 of our 14 rules: it
crashed on selections written as a list of maps (``'SigmaDetection' object has no
attribute 'modifiers'``) and on ``null`` values (``No implementation for SigmaNull``).

pySigma does the hard part. ``SigmaRule.from_yaml`` parses the rule and applies the
value modifiers (``contains``, ``startswith``, ``endswith``, ``all``, ...), and
``parsed_condition.parse()`` returns the condition as a resolved tree: ``1 of
filter_*`` and ``all of selection_*`` are already expanded, lists of maps are
already ORs. All that is left here is to evaluate that tree:

* ``ConditionAND`` / ``ConditionOR`` / ``ConditionNOT``
* ``ConditionFieldEqualsValueExpression``: one field compared with one value
* ``ConditionValueExpression``: a keyword, searched in every field

Semantics follow the Sigma specification: string comparison is case-insensitive
(unless ``|cased``), ``*`` and ``?`` are wildcards, ``null`` matches a missing or
empty field, a missing field never equals a value. The rule's ``logsource`` is
honoured for Sysmon (``category: process_creation`` only looks at EventID 1, and so
on), as a SIEM backend with the Sysmon pipeline would do.

Anything this module does not implement raises ``UnsupportedSigmaFeature`` when the
rule is compiled, never at match time, so an unsupported rule is reported once at
load instead of silently never matching.
"""

import ipaddress
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.rule import SigmaRule
from sigma.types import (
    SigmaBool,
    SigmaCasedString,
    SigmaCIDRExpression,
    SigmaExists,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaString,
    SpecialChars,
)

Event = Mapping[str, str | None]
Predicate = Callable[[Event], bool]

# Sigma logsource category -> Sysmon EventIDs (as in pySigma's Sysmon pipeline).
SYSMON_CATEGORY_EVENT_IDS: dict[str, frozenset[str]] = {
    "process_creation": frozenset({"1"}),
    "file_change": frozenset({"2"}),
    "network_connection": frozenset({"3"}),
    "process_termination": frozenset({"5"}),
    "driver_load": frozenset({"6"}),
    "image_load": frozenset({"7"}),
    "create_remote_thread": frozenset({"8"}),
    "raw_access_thread": frozenset({"9"}),
    "process_access": frozenset({"10"}),
    "file_event": frozenset({"11"}),
    "registry_add": frozenset({"12"}),
    "registry_delete": frozenset({"12"}),
    "registry_set": frozenset({"13"}),
    "registry_rename": frozenset({"14"}),
    "registry_event": frozenset({"12", "13", "14"}),
    "create_stream_hash": frozenset({"15"}),
    "pipe_created": frozenset({"17", "18"}),
    "wmi_event": frozenset({"19", "20", "21"}),
    "dns_query": frozenset({"22"}),
    "file_delete": frozenset({"23", "26"}),
    "clipboard_capture": frozenset({"24"}),
    "process_tampering": frozenset({"25"}),
    "file_block_executable": frozenset({"27"}),
    "file_block_shredding": frozenset({"28"}),
    "file_executable_detected": frozenset({"29"}),
}


class UnsupportedSigmaFeature(ValueError):
    """The rule uses something this matcher does not evaluate (reported when the rule loads)."""


@dataclass(frozen=True)
class CompiledRule:
    """A Sigma rule ready to test events. ``match`` never raises for normal string-valued events."""

    rule: SigmaRule
    event_ids: frozenset[str] | None  # from the logsource; None = any event
    _predicate: Predicate

    def match(self, event: Event) -> bool:
        if self.event_ids is not None and str(event.get("EventID", "")) not in self.event_ids:
            return False
        return self._predicate(event)


def compile_rule(rule: SigmaRule) -> CompiledRule:
    """Turn a parsed rule into a matcher. Raises UnsupportedSigmaFeature (or pySigma's own errors)."""
    if rule.detection is None or not rule.detection.parsed_condition:
        raise UnsupportedSigmaFeature("rule has no detection condition")
    if len(rule.detection.parsed_condition) != 1:
        raise UnsupportedSigmaFeature("more than one condition")
    tree = rule.detection.parsed_condition[0].parse()
    return CompiledRule(rule=rule, event_ids=_event_ids(rule), _predicate=_compile(tree))


def _event_ids(rule: SigmaRule) -> frozenset[str] | None:
    ls = rule.logsource
    if ls is None or (ls.product or "").lower() != "windows" or ls.service or not ls.category:
        return None  # not a Sysmon category: test the fields only
    try:
        return SYSMON_CATEGORY_EVENT_IDS[ls.category]
    except KeyError:
        raise UnsupportedSigmaFeature(f"unknown Sysmon logsource category '{ls.category}'") from None


# --- condition tree --------------------------------------------------------------------


def _compile(node: object) -> Predicate:
    if isinstance(node, ConditionAND):
        parts = [_compile(a) for a in node.args]
        return lambda e: all(p(e) for p in parts)
    if isinstance(node, ConditionOR):
        parts = [_compile(a) for a in node.args]
        return lambda e: any(p(e) for p in parts)
    if isinstance(node, ConditionNOT):
        (inner,) = [_compile(a) for a in node.args]
        return lambda e: not inner(e)
    if isinstance(node, ConditionFieldEqualsValueExpression):
        return _field_test(node.field, _value_test(node.value))
    if isinstance(node, ConditionValueExpression):  # keyword: contained anywhere in any field
        if isinstance(node.value, SigmaString):
            rx = _string_regex(node.value)
            return lambda e: any(rx.search(v) is not None for v in e.values() if v is not None)
        test = _value_test(node.value)
        return lambda e: any(test(v) for v in e.values() if v is not None)
    raise UnsupportedSigmaFeature(f"condition element {type(node).__name__}")


def _field_test(field: str, test: "ValueTest") -> Predicate:
    if isinstance(test, _Null):
        return lambda e: not e.get(field)  # missing or empty
    if isinstance(test, _Exists):
        return lambda e: (field in e and e[field] is not None) == test.expected
    return lambda e: (v := e.get(field)) is not None and test(v)


# --- values ------------------------------------------------------------------------------


class _Null:
    """Marker: ``field: null``."""

    def __call__(self, value: str) -> bool:
        return not value


@dataclass(frozen=True)
class _Exists:
    """Marker: ``field|exists: true/false``."""

    expected: bool

    def __call__(self, value: str) -> bool:
        return self.expected


ValueTest = Callable[[str], bool]


def _value_test(value: object) -> ValueTest:
    if isinstance(value, SigmaNull):
        return _Null()
    if isinstance(value, SigmaExists):
        return _Exists(bool(value.exists))
    if isinstance(value, SigmaString):  # includes SigmaCasedString
        rx = _string_regex(value)
        return lambda v: rx.fullmatch(v) is not None
    if isinstance(value, SigmaNumber):
        want = value.number
        return lambda v: _as_number(v) == want
    if isinstance(value, SigmaBool):
        want_text = "true" if value.boolean else "false"
        return lambda v: v.strip().lower() in (want_text, "1" if value.boolean else "0")
    if isinstance(value, SigmaRegularExpression):
        rx = value.compile() if hasattr(value, "compile") else re.compile(value.regexp)
        return lambda v: rx.search(v) is not None
    if isinstance(value, SigmaCIDRExpression):
        net = value.network
        return lambda v: _in_network(v, net)
    raise UnsupportedSigmaFeature(f"value type {type(value).__name__} ({value!r})")


def _string_regex(s: SigmaString) -> "re.Pattern[str]":
    pattern: list[str] = []
    for part in s.s:
        if isinstance(part, str):
            pattern.append(re.escape(part))
        elif part == SpecialChars.WILDCARD_MULTI:
            pattern.append(".*")
        elif part == SpecialChars.WILDCARD_SINGLE:
            pattern.append(".")
        else:  # placeholders (%name%) need a processing pipeline to be filled in
            raise UnsupportedSigmaFeature(f"string part {part!r} in {s}")
    flags = re.DOTALL if isinstance(s, SigmaCasedString) else re.DOTALL | re.IGNORECASE
    return re.compile("".join(pattern), flags)


def _as_number(v: str) -> int | float | None:
    try:
        return int(v.strip(), 0) if v.strip().lower().startswith("0x") else int(v)
    except ValueError:
        try:
            return float(v)
        except ValueError:
            return None


def _in_network(v: str, net: "ipaddress.IPv4Network | ipaddress.IPv6Network") -> bool:
    try:
        return ipaddress.ip_address(v.strip()) in net
    except ValueError:
        return False
