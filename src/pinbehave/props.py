"""Ready-made relational properties.

Each takes the implementation ``f`` and the inputs positionally; they apply
to the first argument, which suits single-input functions such as
``sort(xs)``. For anything else write a lambda with named parameters.

None of these is enough on its own: each is satisfied by some trivial
implementation, which is exactly what ``pinbehave audit`` reports.
"""

from __future__ import annotations

from collections import Counter
from typing import Any, Callable


def idempotent(f: Callable[..., Any], *args: Any) -> bool:
    """Applying f to its own output changes nothing: f(f(x)) == f(x)."""
    once = f(*args)
    return f(once, *args[1:]) == once


def involution(f: Callable[..., Any], *args: Any) -> bool:
    """f undoes itself: f(f(x)) == x."""
    return f(f(*args), *args[1:]) == args[0]


def preserves_length(f: Callable[..., Any], *args: Any) -> bool:
    """Output has as many items as the first input."""
    return len(f(*args)) == len(args[0])


def is_permutation(f: Callable[..., Any], *args: Any) -> bool:
    """Output contains exactly the items of the first input, in any order."""
    out = list(f(*args))
    try:
        return Counter(out) == Counter(args[0])
    except TypeError:  # unhashable items
        return sorted(map(repr, out)) == sorted(map(repr, args[0]))


def ordered(f: Callable[..., Any], *args: Any) -> bool:
    """Output is in non-decreasing order."""
    out = list(f(*args))
    return all(a <= b for a, b in zip(out, out[1:]))


def output_in_input(f: Callable[..., Any], *args: Any) -> bool:
    """Output is one of the items of the first input."""
    return f(*args) in args[0]


def subset_of_input(f: Callable[..., Any], *args: Any) -> bool:
    """Every output item appears in the first input."""
    src = list(args[0])
    return all(item in src for item in f(*args))
