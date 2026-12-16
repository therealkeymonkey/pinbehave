"""Findings and the compact JSON report designed for a model to read."""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from typing import Any

ERROR = "error"
WARN = "warn"

CHECK_KINDS = ("ensures", "prop", "exception", "flaky", "example", "lock", "degenerate", "setup",
               "regression", "tamper", "capability", "protected", "approval", "spec")


@dataclass
class Finding:
    level: str  # "error" | "warn"
    spec: str
    check: str  # one of CHECK_KINDS
    message: str
    intent: str | None = None
    input: Any = None
    expected: Any = None
    got: Any = None
    shrunk: bool = False
    location: str | None = None
    hint: str | None = None
    _has: set[str] = field(default_factory=set, repr=False)

    def with_values(self, **kw: Any) -> "Finding":
        """Set input/expected/got, remembering they were set (so None values are still reported)."""
        for k, v in kw.items():
            setattr(self, k, v)
            self._has.add(k)
        return self

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"level": self.level, "spec": self.spec, "check": self.check,
                             "message": self.message}
        if self.intent:
            d["intent"] = self.intent
        for k in ("input", "expected", "got"):
            if k in self._has:
                d[k] = jsonable(getattr(self, k))
        if self.shrunk:
            d["shrunk"] = True
        if self.location:
            d["location"] = self.location
        if self.hint:
            d["hint"] = self.hint
        return d


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    specs_checked: int = 0
    label: str = "specs"  # what specs_checked counts
    extra: dict[str, int] = field(default_factory=dict)  # other counts, e.g. from `guard`

    @property
    def errors(self) -> list[Finding]:
        return [f for f in self.findings if f.level == ERROR]

    @property
    def warnings(self) -> list[Finding]:
        return [f for f in self.findings if f.level == WARN]

    @property
    def ok(self) -> bool:
        return not self.errors

    def exit_code(self, strict: bool = False) -> int:
        """0 = no errors (warnings don't fail unless strict), 1 = failed."""
        return 1 if self.errors or (strict and self.warnings) else 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "pinbehave",
            "ok": self.ok,
            "specs": self.specs_checked if self.label == "specs" else 0,
            "counts": {self.label: self.specs_checked, **self.extra},
            "errors": len(self.errors),
            "warnings": len(self.warnings),
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_json(self, indent: int | None = None) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)

    def to_text(self) -> str:
        lines = []
        for f in self.findings:
            tag = "ERROR" if f.level == ERROR else "WARN "
            lines.append(f"{tag} {f.spec} [{f.check}] {f.message}")
            for k in ("input", "expected", "got"):
                if k in f._has:
                    lines.append(f"      {k}: {jsonable(getattr(f, k))!r}")
            if f.hint:
                lines.append(f"      hint: {f.hint}")
            if f.location:
                lines.append(f"      at {f.location}")
        status = "ok" if self.ok else "FAILED"
        counts = ", ".join(f"{v} {k.replace('_', ' ')}" for k, v in {self.label: self.specs_checked, **self.extra}.items())
        lines.append(f"pinbehave: {status} - {counts}, "
                     f"{len(self.errors)} errors, {len(self.warnings)} warnings")
        return "\n".join(lines)


def jsonable(v: Any) -> Any:
    """Convert a value to something json.dumps accepts, keeping it readable."""
    if v is None or isinstance(v, (bool, int, str)):
        return v
    if isinstance(v, float):
        return v if math.isfinite(v) else repr(v)
    if isinstance(v, dict):
        return {str(k): jsonable(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [jsonable(x) for x in v]
    if isinstance(v, (set, frozenset)):
        items = [jsonable(x) for x in v]
        try:
            return sorted(items)
        except TypeError:
            return items
    return repr(v)


SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "pinbehave report",
    "type": "object",
    "required": ["tool", "ok", "specs", "errors", "warnings", "findings"],
    "additionalProperties": False,
    "properties": {
        "tool": {"const": "pinbehave"},
        "ok": {"type": "boolean"},
        "specs": {"type": "integer", "minimum": 0},
        "counts": {"type": "object", "additionalProperties": {"type": "integer", "minimum": 0}},
        "errors": {"type": "integer", "minimum": 0},
        "warnings": {"type": "integer", "minimum": 0},
        "findings": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["level", "spec", "check", "message"],
                "additionalProperties": False,
                "properties": {
                    "level": {"enum": [ERROR, WARN]},
                    "spec": {"type": "string"},
                    "check": {"enum": list(CHECK_KINDS)},
                    "message": {"type": "string"},
                    "intent": {"type": "string"},
                    "input": {},
                    "expected": {},
                    "got": {},
                    "shrunk": {"type": "boolean"},
                    "location": {"type": "string"},
                    "hint": {"type": "string"},
                },
            },
        },
    },
}
