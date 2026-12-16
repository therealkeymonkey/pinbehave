"""Decorators: @spec, @requires, @ensures, @prop.

Usage::

    @spec("PRICE-001", intent="Unit price times quantity; 10% off over 100 units")
    @requires(lambda qty, price: qty >= 0 and price >= 0)
    @ensures(lambda result, qty, price: 0 <= result <= qty * price)
    @prop(lambda f, qty, price: math.isclose(f(qty, 2 * price), 2 * f(qty, price)))
    def total(qty: int, price: float) -> float: ...

Predicates receive arguments by parameter name. ``result`` is the return
value; ``f`` is the implementation under test (props only), so the same
property can be run against stand-in implementations.
"""

from __future__ import annotations

import functools
import inspect
import os
from typing import Any, Callable, Iterable

from . import registry
from .registry import Contract, SpecEntry

_MISSING = object()
_runtime_enabled = os.environ.get("PINBEHAVE_RUNTIME", "0") == "1"


def set_runtime_checks(enabled: bool) -> None:
    """Turn checking of requires/ensures on every call on or off."""
    global _runtime_enabled
    _runtime_enabled = enabled


def runtime_checks_enabled() -> bool:
    return _runtime_enabled


class ContractSignatureError(TypeError):
    pass


class ContractViolation(AssertionError):
    def __init__(self, spec_id: str, contract: Contract, args: dict[str, Any], result: Any = _MISSING):
        self.spec_id = spec_id
        self.contract = contract
        self.args = args
        self.result = result
        msg = f"[{spec_id}] {contract.kind} violated: {contract.source} with args={args!r}"
        if result is not _MISSING:
            msg += f" result={result!r}"
        super().__init__(msg)


class PreconditionError(ContractViolation):
    pass


class PostconditionError(ContractViolation):
    pass


def call_pred(pred: Callable[..., Any], args: dict[str, Any], *, result: Any = _MISSING,
              f: Callable[..., Any] | None = None) -> Any:
    """Call a predicate, binding parameters by name.

    A predicate with ``*args`` is called positionally instead:
    props get ``(f, *args)``, ensures get ``(result, *args)``.
    """
    sig = inspect.signature(pred)
    params = list(sig.parameters.values())
    if any(p.kind is p.VAR_POSITIONAL for p in params):
        lead = []
        if f is not None:
            lead.append(f)
        elif result is not _MISSING:
            lead.append(result)
        return pred(*lead, *args.values())

    kwargs: dict[str, Any] = {}
    has_var_kw = False
    for p in params:
        if p.kind is p.VAR_KEYWORD:
            has_var_kw = True
            continue
        if p.name == "f" and f is not None:
            kwargs["f"] = f
        elif p.name == "result" and result is not _MISSING:
            kwargs["result"] = result
        elif p.name in args:
            kwargs[p.name] = args[p.name]
        elif p.default is p.empty:
            raise ContractSignatureError(
                f"predicate {registry.pred_source(pred)!r} needs parameter {p.name!r}, "
                f"which is not an argument of the function (available: {', '.join(args)})"
            )
    if has_var_kw:
        for k, v in args.items():
            kwargs.setdefault(k, v)
    return pred(**kwargs)


def holds(pred: Callable[..., Any], args: dict[str, Any], **kw: Any) -> bool:
    """True if the predicate returns truthy; a predicate that raises counts as False."""
    try:
        return bool(call_pred(pred, args, **kw))
    except ContractSignatureError:
        raise
    except Exception:
        return False


def bind_args(fn: Callable[..., Any], a: tuple[Any, ...], kw: dict[str, Any]) -> dict[str, Any]:
    bound = inspect.signature(fn).bind(*a, **kw)
    bound.apply_defaults()
    return dict(bound.arguments)


def spec(spec_id: str, *, intent: str, strategies: dict[str, Any] | None = None,
         boundaries: dict[str, Iterable[Any]] | None = None,
         raises: tuple[type[BaseException], ...] = (),
         allow_degenerate: Iterable[str] = (), examples: bool = True) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Register a function under a spec id with a plain-language intent.

    strategies: Hypothesis strategies per parameter, overriding type-hint inference.
    boundaries: values per parameter to always try along with their neighbours
                (e.g. ``{"qty": [100, 500]}`` also tries 99, 101, 499, 501).
    raises: exceptions the function may legitimately raise for valid inputs.
    allow_degenerate: stand-in names the audit should not warn about.
    examples: whether a locked examples file is required (default True).
    """
    if not intent or not intent.strip():
        raise ValueError(f"spec {spec_id!r}: intent must be a non-empty description")

    def deco(fn: Callable[..., Any]) -> Callable[..., Any]:
        raw = getattr(fn, "__pinbehave_raw__", fn)
        entry = SpecEntry(
            id=spec_id,
            intent=intent.strip(),
            fn=raw,
            strategies=dict(strategies or {}),
            boundaries={k: list(v) for k, v in (boundaries or {}).items()},
            raises=tuple(raises),
            allow_degenerate=tuple(allow_degenerate),
            examples_required=examples,
        )
        for c in getattr(raw, "__pinbehave_pending__", []):
            _attach(entry, c)
        _validate(entry)
        registry.register(entry)

        @functools.wraps(raw)
        def wrapper(*a: Any, **kw: Any) -> Any:
            if not _runtime_enabled:
                return raw(*a, **kw)
            args = bind_args(raw, a, kw)
            for c in entry.requires:
                if not holds(c.pred, args):
                    raise PreconditionError(spec_id, c, args)
            result = raw(*a, **kw)
            for c in entry.ensures:
                if not holds(c.pred, args, result=result):
                    raise PostconditionError(spec_id, c, args, result)
            return result

        wrapper.__pinbehave_id__ = spec_id  # type: ignore[attr-defined]
        wrapper.__pinbehave_raw__ = raw  # type: ignore[attr-defined]
        wrapper.__pinbehave_entry__ = entry  # type: ignore[attr-defined]
        return wrapper

    return deco


def _attach(entry: SpecEntry, c: Contract, *, front: bool = False) -> None:
    target = {"requires": entry.requires, "ensures": entry.ensures, "prop": entry.props}[c.kind]
    if front:
        target.insert(0, c)
    else:
        target.append(c)


def _validate(entry: SpecEntry) -> None:
    names = {p.name for p in entry.params}
    for key in [*entry.strategies, *entry.boundaries]:
        if key not in names:
            raise ValueError(f"spec {entry.id!r}: {key!r} is not a parameter of {entry.fn.__name__}")


def _contract(kind: str) -> Callable[..., Callable[[Callable[..., Any]], Callable[..., Any]]]:
    def factory(pred: Callable[..., Any], desc: str | None = None) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        def deco(fn: Callable[..., Any]) -> Callable[..., Any]:
            c = Contract(kind, pred, desc)
            entry = getattr(fn, "__pinbehave_entry__", None)
            if entry is not None:  # placed above @spec
                _attach(entry, c, front=True)
            else:  # decorators apply bottom-up; prepend to keep source order
                fn.__pinbehave_pending__ = [c, *getattr(fn, "__pinbehave_pending__", [])]  # type: ignore[attr-defined]
            return fn
        return deco

    factory.__name__ = kind
    return factory


requires = _contract("requires")
requires.__doc__ = "Precondition on the inputs. Inputs that fail it are not valid and are skipped when fuzzing."
ensures = _contract("ensures")
ensures.__doc__ = "Postcondition: a predicate over ``result`` and the inputs that must hold for every valid input."
prop = _contract("prop")
prop.__doc__ = ("Relational property: a predicate over ``f`` (the implementation) and the inputs, "
                "e.g. ``lambda f, xs: f(f(xs)) == f(xs)``.")
