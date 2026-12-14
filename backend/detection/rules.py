"""Loads detection rules from YAML and evaluates their match conditions.

The rule format is documented at the top of rules/detection_rules.yaml.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable
from urllib.parse import unquote_plus

import yaml

import os

# <project>/rules/detection_rules.yaml  (this file is <project>/backend/detection/rules.py)
RULES_PATH = Path(os.environ.get("SIEM_RULES",
                                 Path(__file__).resolve().parents[2] / "rules" / "detection_rules.yaml"))

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
VALID_TYPES = {"signature", "threshold", "sequence"}


class RuleError(ValueError):
    """Raised when the YAML rule file is invalid."""


# --- event field access --------------------------------------------------------------

def decode_url(url: str | None) -> str:
    """Decode a URL twice (attackers double-encode payloads)."""
    text = url or ""
    for _ in range(2):
        text = unquote_plus(text)
    return text


def command_line_exe(command_line: str | None) -> str:
    """Return only the executable path of a command line or service ImagePath."""
    cmd = (command_line or "").strip()
    if cmd.startswith('"'):
        return cmd[1:].split('"', 1)[0]
    m = re.match(r"(?i)(.+?\.(exe|dll|bat|cmd|ps1|vbs|sys))(\s|$)", cmd)
    return m.group(1) if m else cmd.split(" ", 1)[0]


# Rule field names -> where the normalizer stores them (columns first, then `extra`).
FIELD_ALIASES = {
    "url": ("path", "url"),
    "event_id": ("event_code",),
}


def get_field(event: dict, name: str) -> Any:
    """Read a (possibly virtual) field from a normalized event.

    Columns are read directly; anything else falls back to the event's `extra` JSON
    (web fields such as http_status, user_agent and path live there).
    """
    extra = event.get("extra") or {}
    if name.startswith("extra."):
        return extra.get(name[6:])
    if name == "hour":  # local hour of day, for working-hours rules
        ts = event.get("ts")
        return ts.hour if ts is not None else None
    if name == "url_decoded":
        return extra.get("url_decoded") or decode_url(get_field(event, "url"))
    if name == "command_line_exe":
        return command_line_exe(event.get("command_line"))
    value = event.get(name)
    if value in (None, ""):
        value = extra.get(name)
    if value in (None, "") and name in FIELD_ALIASES:
        for alias in FIELD_ALIASES[name]:
            value = event.get(alias) or extra.get(alias)
            if value not in (None, ""):
                break
    return value


# --- condition compiler --------------------------------------------------------------

Predicate = Callable[[dict], bool]
OPERATORS = {"equals", "in", "not_in", "regex", "not_regex", "exists", "lt", "gte"}


def _compile_field(name: str, spec: dict) -> Predicate:
    if not isinstance(spec, dict) or not spec:
        raise RuleError(f"condition for '{name}' must be a mapping of operators")
    unknown = set(spec) - OPERATORS
    if unknown:
        raise RuleError(f"unknown operator(s) {sorted(unknown)} for '{name}'")

    checks: list[Callable[[Any], bool]] = []
    if "exists" in spec:
        want = bool(spec["exists"])
        checks.append(lambda v: (v not in (None, "", "-")) == want)
    if "equals" in spec:
        target = spec["equals"]
        checks.append(lambda v: v is not None and str(v).lower() == str(target).lower())
    if "in" in spec:
        values = {str(x).lower() for x in spec["in"]}
        checks.append(lambda v: v is not None and str(v).lower() in values)
    if "not_in" in spec:
        values = {str(x).lower() for x in spec["not_in"]}
        checks.append(lambda v: v is None or str(v).lower() not in values)
    if "regex" in spec:
        rx = _regex(name, spec["regex"])
        checks.append(lambda v: v is not None and rx.search(str(v)) is not None)
    if "not_regex" in spec:
        rx = _regex(name, spec["not_regex"])
        checks.append(lambda v: v is None or rx.search(str(v)) is None)
    if "lt" in spec:
        limit = float(spec["lt"])
        checks.append(lambda v: _num(v) is not None and _num(v) < limit)
    if "gte" in spec:
        limit = float(spec["gte"])
        checks.append(lambda v: _num(v) is not None and _num(v) >= limit)

    return lambda e: all(check(get_field(e, name)) for check in checks)


def _regex(name: str, pattern: str) -> re.Pattern:
    try:
        return re.compile(str(pattern).strip())
    except re.error as exc:
        raise RuleError(f"bad regex for '{name}': {exc}") from exc


def _num(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def compile_match(match: dict | None) -> Predicate:
    """Compile a `match:` block into a predicate over event dicts."""
    if not match:
        return lambda e: True
    if not isinstance(match, dict):
        raise RuleError("match must be a mapping")
    preds: list[Predicate] = []
    for key, spec in match.items():
        if key == "any":
            if not isinstance(spec, list) or not spec:
                raise RuleError("'any' must be a non-empty list of match blocks")
            alternatives = [compile_match(block) for block in spec]
            preds.append(lambda e, alts=alternatives: any(p(e) for p in alts))
        else:
            preds.append(_compile_field(key, spec))
    return lambda e: all(p(e) for p in preds)


def event_types_of(match: dict | None) -> set[str] | None:
    """Event types a match block can accept (used to pre-filter in SQL). None = any."""
    if not match:
        return None
    spec = match.get("event_type")
    if isinstance(spec, dict):
        if "equals" in spec:
            return {str(spec["equals"])}
        if "in" in spec:
            return {str(x) for x in spec["in"]}
    if "any" in match:
        found: set[str] = set()
        for block in match["any"]:
            types = event_types_of(block)
            if types is None:
                return None
            found |= types
        return found
    return None


# --- rules -------------------------------------------------------------------------

@dataclass
class Rule:
    id: str
    name: str
    severity: str
    mitre: list[dict]
    log_source: str
    description: str
    type: str
    group_by: list[str]
    title: str
    summary: str
    raw: dict
    match: Predicate = field(repr=False, default=lambda e: True)
    event_types: set[str] | None = None
    threshold: int = 1
    window_minutes: float = 0
    distinct: str | None = None
    first: Predicate | None = field(repr=False, default=None)
    then: Predicate | None = field(repr=False, default=None)
    within_minutes: float = 0
    decode_powershell: bool = False

    @property
    def mitre_id(self) -> str:
        return self.mitre[0]["id"] if self.mitre else ""

    @property
    def mitre_name(self) -> str:
        return self.mitre[0].get("name", "") if self.mitre else ""

    def logic_summary(self) -> str:
        """Plain-English logic for the Rules tab. A rule's own `logic:` text wins."""
        if self.raw.get("logic"):
            return " ".join(str(self.raw["logic"]).split())
        keys = ", ".join(self.group_by) or "everything"
        if self.type == "signature":
            return f"Any matching event; one alert per {keys}"
        if self.type == "threshold":
            what = f"{self.threshold}+ different {self.distinct} values" if self.distinct \
                else f"{self.threshold}+ matching events"
            return f"{what} within {self.window_minutes:g} min, per {keys}"
        first = self.raw["first"]
        return (f"{first.get('threshold', 5)}+ failures within {first.get('window_minutes', 30):g} min, "
                f"then a success within {self.within_minutes:g} min, per {keys}")

    def to_dict(self) -> dict:
        return {
            "rule_id": self.id, "name": self.name, "severity": self.severity,
            "mitre": self.mitre, "mitre_id": self.mitre_id, "mitre_name": self.mitre_name,
            "log_source": self.log_source, "description": self.description,
            "type": self.type, "logic_summary": self.logic_summary(),
        }


def _build_rule(raw: dict) -> Rule:
    for key in ("id", "name", "severity", "type"):
        if not raw.get(key):
            raise RuleError(f"rule {raw.get('id', '?')} is missing '{key}'")
    rid = raw["id"]
    if raw["type"] not in VALID_TYPES:
        raise RuleError(f"{rid}: type must be one of {sorted(VALID_TYPES)}")
    if raw["severity"] not in SEVERITY_RANK:
        raise RuleError(f"{rid}: unknown severity '{raw['severity']}'")
    mitre = raw.get("mitre") or []
    if isinstance(mitre, dict):
        mitre = [mitre]

    rule = Rule(
        id=rid, name=raw["name"], severity=raw["severity"], mitre=mitre,
        log_source=raw.get("log_source", ""), description=raw.get("description", ""),
        type=raw["type"], group_by=list(raw.get("group_by") or []),
        title=raw.get("title", raw["name"]), summary=" ".join(str(raw.get("summary", "")).split()),
        raw=raw, decode_powershell=bool(raw.get("decode_powershell")),
    )
    try:
        if rule.type == "sequence":
            first, then = raw.get("first") or {}, raw.get("then") or {}
            rule.first = compile_match(first.get("match"))
            rule.then = compile_match(then.get("match"))
            rule.threshold = int(first.get("threshold", 5))
            rule.window_minutes = float(first.get("window_minutes", 30))
            rule.within_minutes = float(raw.get("within_minutes", 30))
            a, b = event_types_of(first.get("match")), event_types_of(then.get("match"))
            rule.event_types = None if a is None or b is None else a | b
        else:
            rule.match = compile_match(raw.get("match"))
            rule.event_types = event_types_of(raw.get("match"))
            rule.threshold = int(raw.get("threshold", 1))
            rule.window_minutes = float(raw.get("window_minutes", 0))
            rule.distinct = raw.get("distinct")
            if rule.type == "threshold" and rule.window_minutes <= 0:
                raise RuleError("threshold rules need window_minutes > 0")
    except RuleError as exc:
        raise RuleError(f"{rid}: {exc}") from exc
    return rule


def load_rules(path: Path | str | None = None) -> list[Rule]:
    path = Path(path or RULES_PATH)
    with open(path, encoding="utf-8") as fh:
        doc = yaml.safe_load(fh) or {}
    raw_rules = doc.get("rules") if isinstance(doc, dict) else doc
    if not isinstance(raw_rules, list):
        raise RuleError(f"{path}: expected a 'rules:' list")
    rules = [_build_rule(r) for r in raw_rules]
    ids = [r.id for r in rules]
    dupes = {i for i in ids if ids.count(i) > 1}
    if dupes:
        raise RuleError(f"duplicate rule ids: {sorted(dupes)}")
    return rules


# --- PowerShell decoding (LH-009 enrichment) -------------------------------------------

ENCODED_RE = re.compile(r"(?i)\s-e[a-z]*\s+([A-Za-z0-9+/=]{16,})")


def decode_powershell(command_line: str | None) -> str | None:
    """Decode a `powershell -EncodedCommand <base64 UTF-16LE>` payload, if present."""
    m = ENCODED_RE.search(command_line or "")
    if not m:
        return None
    blob = m.group(1)
    try:
        return base64.b64decode(blob + "=" * (-len(blob) % 4)).decode("utf-16-le", errors="replace").strip()
    except (binascii.Error, ValueError):
        return None
