"""Locked example files: human-approved input/output cases, protected by a hash.

File: ``<locked_dir>/<SPEC-ID>.json``::

    {
      "spec": "PRICE-001",
      "cases": [
        {"args": [100, 2.0], "expected": 200.0, "note": "no discount at exactly 100"},
        {"args": [-1, 2.0], "raises": "ValueError"}
      ],
      "approved_by": "jane",
      "approved_at": "2026-12-09T19:30:00+00:00",
      "sha256": "..."
    }

Anyone (including a model) may write a draft: the same file with
``sha256`` null. Only ``pinbehave lock`` (interactive, human-run) fills in
``approved_by`` and ``sha256``. Changing cases or approver afterwards breaks
the hash, and the check fails.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

LOCKED = "locked"
DRAFT = "draft"
TAMPERED = "tampered"


class LockFileError(ValueError):
    pass


@dataclass
class LockFile:
    spec: str
    cases: list[dict[str, Any]]
    path: Path
    approved_by: str | None = None
    approved_at: str | None = None
    sha256: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def status(self) -> str:
        if not self.sha256:
            return DRAFT
        if compute_hash(self.spec, self.cases, self.approved_by) != self.sha256:
            return TAMPERED
        return LOCKED

    def to_dict(self) -> dict[str, Any]:
        return {"spec": self.spec, "cases": self.cases, "approved_by": self.approved_by,
                "approved_at": self.approved_at, "sha256": self.sha256, **self.extra}

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self.to_dict(), indent=2, ensure_ascii=False) + "\n")


def safe_name(spec_id: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9._-]+", spec_id):
        raise LockFileError(f"spec id {spec_id!r} must only use letters, digits, '.', '_' and '-'")
    return spec_id


def path_for(locked_dir: Path, spec_id: str) -> Path:
    return locked_dir / f"{safe_name(spec_id)}.json"


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_hash(spec: str, cases: list[dict[str, Any]], approved_by: str | None) -> str:
    payload = canonical({"spec": spec, "cases": cases, "approved_by": approved_by})
    return hashlib.sha256(payload.encode()).hexdigest()


def validate_cases(cases: Any) -> list[dict[str, Any]]:
    if not isinstance(cases, list) or not cases:
        raise LockFileError("'cases' must be a non-empty list")
    for i, c in enumerate(cases):
        if not isinstance(c, dict):
            raise LockFileError(f"case {i} must be an object")
        unknown = set(c) - {"args", "kwargs", "expected", "raises", "note"}
        if unknown:
            raise LockFileError(f"case {i} has unknown keys: {sorted(unknown)}")
        if ("expected" in c) == ("raises" in c):
            raise LockFileError(f"case {i} needs exactly one of 'expected' or 'raises'")
        if not isinstance(c.get("args", []), list):
            raise LockFileError(f"case {i}: 'args' must be a list")
        if not isinstance(c.get("kwargs", {}), dict):
            raise LockFileError(f"case {i}: 'kwargs' must be an object")
    return cases


def load(path: Path) -> LockFile:
    try:
        data = json.loads(path.read_text())
    except json.JSONDecodeError as e:
        raise LockFileError(f"{path}: invalid JSON: {e}") from e
    if not isinstance(data, dict) or "spec" not in data:
        raise LockFileError(f"{path}: missing 'spec'")
    known = {"spec", "cases", "approved_by", "approved_at", "sha256"}
    return LockFile(
        spec=data["spec"],
        cases=validate_cases(data.get("cases")),
        path=path,
        approved_by=data.get("approved_by"),
        approved_at=data.get("approved_at"),
        sha256=data.get("sha256"),
        extra={k: v for k, v in data.items() if k not in known},
    )


def write_draft(locked_dir: Path, spec_id: str, cases: list[dict[str, Any]]) -> Path:
    """Write (or replace) an unapproved draft. Safe for a model to call."""
    lf = LockFile(spec=spec_id, cases=validate_cases(cases), path=path_for(locked_dir, spec_id))
    lf.save()
    return lf.path


def approve(lf: LockFile, approved_by: str) -> None:
    lf.approved_by = approved_by
    lf.approved_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    lf.sha256 = compute_hash(lf.spec, lf.cases, approved_by)
    lf.save()
