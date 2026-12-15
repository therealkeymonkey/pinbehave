"""Degenerate-implementation audit.

A property set is too weak if a trivial implementation satisfies it.
``audit`` runs a set of stand-ins (identity, constant, first element,
empty, None) against a spec's ensures + props (and its locked examples) and
warns about any stand-in that passes.
"""

from __future__ import annotations

import typing
import warnings
from dataclasses import dataclass, field
from typing import Any, Callable

from .contracts import holds
from .examples import run_cases
from .fuzz import InputGenerationError, find_counterexample, input_strategy
from .registry import SpecEntry

Standin = Callable[..., Any]
StandinFactory = Callable[[SpecEntry], "Standin | None"]

_FACTORIES: dict[str, StandinFactory] = {}


def register_standin(name: str, factory: StandinFactory) -> None:
    """Add a stand-in. ``factory(entry)`` returns a callable with the spec's
    signature, or None if the stand-in doesn't apply to that spec."""
    _FACTORIES[name] = factory


def standins_for(entry: SpecEntry) -> dict[str, Standin]:
    out: dict[str, Standin] = {}
    for name, factory in _FACTORIES.items():
        if name in entry.allow_degenerate:
            continue
        try:
            fn = factory(entry)
        except Exception:
            fn = None
        if fn is not None:
            out[name] = fn
    return out


# ------------------------------------------------------------ built-ins

def _first_arg(entry: SpecEntry, a: tuple[Any, ...], k: dict[str, Any]) -> Any:
    if a:
        return a[0]
    return k[entry.params[0].name]


def _identity(entry: SpecEntry) -> Standin | None:
    if not entry.params:
        return None
    return lambda *a, **k: _first_arg(entry, a, k)


def _first_element(entry: SpecEntry) -> Standin | None:
    if not entry.params:
        return None

    def fn(*a: Any, **k: Any) -> Any:
        x = _first_arg(entry, a, k)
        return x[0] if len(x) else x
    return fn


_ZEROS: dict[Any, Any] = {int: 0, float: 0.0, str: "", bytes: b"", bool: False,
                          list: [], dict: {}, set: set(), frozenset: frozenset(), tuple: ()}


def _return_type(entry: SpecEntry) -> Any:
    try:
        return typing.get_type_hints(entry.fn).get("return")
    except Exception:
        return None


def _empty(entry: SpecEntry) -> Standin | None:
    rt = _return_type(entry)
    base = typing.get_origin(rt) or rt
    if base not in _ZEROS:
        return None
    zero = _ZEROS[base]
    return lambda *a, **k: type(zero)(zero) if isinstance(zero, (list, dict, set)) else zero


def _none(entry: SpecEntry) -> Standin | None:
    return lambda *a, **k: None


def _constant(entry: SpecEntry) -> Standin | None:
    """Always return what the real implementation returns for one sample input."""
    try:
        strategy = input_strategy(entry).filter(lambda args: all(holds(r.pred, args) for r in entry.requires))
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            for _ in range(5):
                sample = strategy.example()
                try:
                    value = entry.fn(**sample)
                except Exception:
                    continue
                if value not in (None, 0, "", [], {}, ()):  # those are covered by 'empty'/'none'
                    return lambda *a, **k: value
    except Exception:
        return None
    return None


for _name, _factory in [("identity", _identity), ("constant", _constant), ("first_element", _first_element),
                        ("empty", _empty), ("none", _none)]:
    register_standin(_name, _factory)


# ------------------------------------------------------------ audit

@dataclass
class StandinResult:
    name: str
    satisfied: list[str] = field(default_factory=list)  # sources of checks it passes
    violated: list[str] = field(default_factory=list)
    examples_passed: bool | None = None  # None: no examples to compare

    @property
    def passes_all_checks(self) -> bool:
        return not self.violated


def audit(entry: SpecEntry, cases: list[dict[str, Any]] | None = None, *,
          max_examples: int = 100) -> list[StandinResult]:
    """Run every applicable stand-in against each check separately."""
    results = []
    for name, standin in standins_for(entry).items():
        r = StandinResult(name)
        for c in entry.checks:
            try:
                v = find_counterexample(entry, impl=standin, checks=[c], max_examples=max_examples)
            except InputGenerationError:
                raise
            (r.violated if v else r.satisfied).append(c.source)
        if r.passes_all_checks and cases:
            r.examples_passed = all(res.passed for res in run_cases(standin, cases))
        results.append(r)
    return results
