"""Global registry of specs: id -> intent, function, contracts."""

from __future__ import annotations

import inspect
import re
from dataclasses import dataclass, field
from typing import Any, Callable


@dataclass
class Contract:
    kind: str  # "requires" | "ensures" | "prop"
    pred: Callable[..., Any]
    desc: str | None = None

    @property
    def source(self) -> str:
        return self.desc or pred_source(self.pred)


@dataclass
class SpecEntry:
    id: str
    intent: str
    fn: Callable[..., Any]  # the undecorated implementation
    requires: list[Contract] = field(default_factory=list)
    ensures: list[Contract] = field(default_factory=list)
    props: list[Contract] = field(default_factory=list)
    strategies: dict[str, Any] = field(default_factory=dict)
    boundaries: dict[str, list[Any]] = field(default_factory=dict)
    raises: tuple[type[BaseException], ...] = ()
    allow_degenerate: tuple[str, ...] = ()
    examples_required: bool = True

    @property
    def checks(self) -> list[Contract]:
        """Contracts that judge outputs (used for fuzzing and auditing)."""
        return [*self.ensures, *self.props]

    @property
    def location(self) -> str | None:
        try:
            path = inspect.getsourcefile(self.fn)
            _, line = inspect.getsourcelines(self.fn)
            return f"{path}:{line}"
        except (TypeError, OSError):
            return None

    @property
    def params(self) -> list[inspect.Parameter]:
        return list(inspect.signature(self.fn).parameters.values())


_REGISTRY: dict[str, SpecEntry] = {}


class DuplicateSpecError(ValueError):
    pass


def register(entry: SpecEntry) -> None:
    existing = _REGISTRY.get(entry.id)
    if existing is not None and _qualname(existing.fn) != _qualname(entry.fn):
        raise DuplicateSpecError(
            f"spec id {entry.id!r} is used by both {_qualname(existing.fn)} and {_qualname(entry.fn)}"
        )
    _REGISTRY[entry.id] = entry


def get(spec_id: str) -> SpecEntry:
    try:
        return _REGISTRY[spec_id]
    except KeyError:
        raise KeyError(f"no spec registered with id {spec_id!r}") from None


def all_specs() -> list[SpecEntry]:
    return sorted(_REGISTRY.values(), key=lambda e: e.id)


def clear() -> None:
    _REGISTRY.clear()


def _qualname(fn: Callable[..., Any]) -> str:
    return f"{getattr(fn, '__module__', '?')}.{getattr(fn, '__qualname__', repr(fn))}"


def pred_source(pred: Callable[..., Any]) -> str:
    """Best-effort source text of a predicate, e.g. 'lambda result: result >= 0'."""
    name = getattr(pred, "__name__", "")
    if name and name != "<lambda>":
        return name
    try:
        src = inspect.getsource(pred)
    except (OSError, TypeError):
        try:
            params = ", ".join(inspect.signature(pred).parameters)
        except (TypeError, ValueError):
            return repr(pred)
        return f"lambda {params}: <source unavailable>"
    start = src.find("lambda")
    if start < 0:
        return src.strip()
    depth = 0
    in_body = False
    out = []
    for ch in src[start:]:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif ch == ":" and depth == 0:
            in_body = True
        elif ch == "," and depth == 0 and in_body:
            break
        elif ch == "\n" and depth == 0 and in_body:
            break
        out.append(ch)
    return re.sub(r"\s+", " ", "".join(out)).strip()
