"""Generate inputs with Hypothesis and look for a contract/property violation."""

from __future__ import annotations

import copy
import enum
import inspect
import types
import typing
from dataclasses import dataclass
from typing import Any, Callable, Literal, Union, get_args, get_origin

from hypothesis import HealthCheck, Phase, Verbosity, given, reject, settings
from hypothesis import strategies as st
from hypothesis.errors import FailedHealthCheck, Flaky, Unsatisfiable

from .contracts import _MISSING, holds
from .registry import Contract, SpecEntry


class InputGenerationError(Exception):
    """pinbehave could not generate valid inputs for a spec."""


@dataclass
class Violation:
    kind: str  # "ensures" | "prop" | "exception" | "flaky"
    args: dict[str, Any]
    contract: Contract | None = None
    result: Any = _MISSING
    error: str | None = None


# ---------------------------------------------------------------- strategies

def strategy_for(tp: Any) -> st.SearchStrategy[Any]:
    """Strategy for a type hint, with tamer defaults than st.from_type
    (no NaN/infinity, bounded numbers, short collections)."""
    if tp is Any or tp is inspect.Parameter.empty:
        raise InputGenerationError("missing type hint")
    if tp is type(None) or tp is None:
        return st.none()
    if tp is bool:
        return st.booleans()
    if tp is int:  # small values first: most edge-case bugs live near zero
        return st.one_of(st.integers(-128, 128), st.integers(-1_000_000, 1_000_000))
    if tp is float:
        return st.one_of(st.floats(-128, 128, allow_nan=False, allow_infinity=False),
                         st.floats(-1e6, 1e6, allow_nan=False, allow_infinity=False))
    if tp is str:
        return st.text(max_size=20)
    if tp is bytes:
        return st.binary(max_size=20)
    if isinstance(tp, type) and issubclass(tp, enum.Enum):
        return st.sampled_from(list(tp))

    origin, args = get_origin(tp), get_args(tp)
    if origin is Union or origin is types.UnionType:
        return st.one_of(*[strategy_for(a) for a in args])
    if origin is Literal:
        return st.sampled_from(list(args))
    if origin in (list, typing.List) or tp is list:
        return st.lists(strategy_for(args[0]) if args else st.integers(), max_size=20)
    if origin in (set, frozenset) or tp in (set, frozenset):
        inner = strategy_for(args[0]) if args else st.integers()
        return st.frozensets(inner, max_size=20) if (origin or tp) is frozenset else st.sets(inner, max_size=20)
    if origin is tuple or tp is tuple:
        if not args:
            return st.tuples()
        if len(args) == 2 and args[1] is Ellipsis:
            return st.lists(strategy_for(args[0]), max_size=20).map(tuple)
        return st.tuples(*[strategy_for(a) for a in args])
    if origin is dict or tp is dict:
        k, v = (args or (str, int))
        return st.dictionaries(strategy_for(k), strategy_for(v), max_size=10)
    return st.from_type(tp)


def _neighbours(values: list[Any]) -> list[Any]:
    out: list[Any] = []
    for v in values:
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            cands = [v]
        else:
            step = 1 if isinstance(v, int) else max(abs(v) * 1e-9, 1e-9)
            cands = [v - step, v, v + step]
        out.extend(c for c in cands if c not in out)
    return out


def input_strategy(entry: SpecEntry) -> st.SearchStrategy[dict[str, Any]]:
    try:
        hints = typing.get_type_hints(entry.fn)
    except Exception:
        hints = {}
    fields: dict[str, st.SearchStrategy[Any]] = {}
    for p in entry.params:
        if p.kind in (p.VAR_POSITIONAL, p.VAR_KEYWORD):
            continue
        if p.name in entry.strategies:
            base = entry.strategies[p.name]
        elif p.name in hints:
            try:
                base = strategy_for(hints[p.name])
            except InputGenerationError:
                base = None
            except Exception as e:  # st.from_type can fail on exotic types
                raise InputGenerationError(
                    f"cannot build inputs for parameter {p.name!r} ({hints[p.name]!r}): {e}; "
                    f"pass strategies={{'{p.name}': ...}} to @spec") from e
        else:
            base = None
        if base is None:
            if p.default is not p.empty:
                base = st.just(p.default)
            else:
                raise InputGenerationError(
                    f"cannot build inputs for parameter {p.name!r}: add a type hint "
                    f"or pass strategies={{'{p.name}': ...}} to @spec")
        if p.name in entry.boundaries:
            base = st.one_of(st.sampled_from(_neighbours(entry.boundaries[p.name])), base)
        fields[p.name] = base
    return st.fixed_dictionaries(fields)


# ---------------------------------------------------------------- search

class _Found(Exception):
    def __init__(self, violation: Violation):
        super().__init__(violation.kind)
        self.violation = violation


def _settings(max_examples: int) -> settings:
    return settings(
        max_examples=max_examples,
        database=None,
        deadline=None,
        derandomize=True,
        report_multiple_bugs=False,
        verbosity=Verbosity.quiet,
        phases=[Phase.explicit, Phase.generate, Phase.shrink],
        suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large],
    )


def find_counterexample(entry: SpecEntry, impl: Callable[..., Any] | None = None,
                        checks: list[Contract] | None = None, *, max_examples: int = 200,
                        include_exceptions: bool = True) -> Violation | None:
    """Search for valid inputs on which ``impl`` breaks one of ``checks``.

    Defaults: impl is the spec's own function, checks are its ensures + props.
    Returns the shrunk (minimal) violation, or None if none was found.
    """
    impl = impl or entry.fn
    checks = entry.checks if checks is None else checks
    strategy = input_strategy(entry)

    @_settings(max_examples)
    @given(strategy)
    def run(args: dict[str, Any]) -> None:
        if not all(holds(r.pred, args) for r in entry.requires):
            reject()
        try:
            result = impl(**copy.deepcopy(args))
        except entry.raises:
            return
        except Exception as e:
            if include_exceptions:
                raise _Found(Violation("exception", dict(args), error=f"{type(e).__name__}: {e}"))
            return
        for c in checks:
            if c.kind == "ensures":
                ok = holds(c.pred, copy.deepcopy(args), result=result)
            else:
                ok = holds(c.pred, copy.deepcopy(args), f=impl)
            if not ok:
                raise _Found(Violation(c.kind, dict(args), contract=c, result=result))

    try:
        run()
    except _Found as found:
        return found.violation
    except Flaky as e:
        return Violation("flaky", {}, error=f"failure was not reproducible (non-deterministic code?): {e}")
    except (Unsatisfiable, FailedHealthCheck) as e:
        raise InputGenerationError(
            "could not generate enough inputs that satisfy @requires; narrow the inputs with "
            f"strategies= on @spec ({type(e).__name__})") from e
    return None
