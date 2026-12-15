"""Benchmark tasks: intent, visible examples, hidden ground truth, reference solution.

Visible examples are the same in both conditions (A: a pytest file the model sees;
B: approved pinbehave locked examples). They deliberately do not cover every edge
case; the hidden tests do.
"""

from __future__ import annotations

TASKS = [
    {
        "id": "pricing",
        "spec_id": "BENCH-PRICING",
        "func": "total",
        "signature": "def total(qty: int, price: float) -> float",
        "intent": ("Order total: quantity times unit price. 10% off the whole order when quantity is over 100, "
                   "15% off when quantity is over 500. Quantity and price are never negative."),
        "examples": [
            {"args": [10, 2.5], "expected": 25.0},
            {"args": [200, 1.0], "expected": 180.0},
            {"args": [1000, 1.0], "expected": 850.0},
        ],
        "hidden": '''
def test_basic(): assert close(impl.total(10, 2.5), 25.0)
def test_exactly_100(): assert close(impl.total(100, 2.0), 200.0)
def test_101(): assert close(impl.total(101, 2.0), 181.8)
def test_exactly_500(): assert close(impl.total(500, 1.0), 450.0)
def test_501(): assert close(impl.total(501, 1.0), 425.85)
def test_zero(): assert close(impl.total(0, 9.99), 0.0)
def test_zero_price(): assert close(impl.total(700, 0.0), 0.0)
''',
        "reference": '''
def total(qty: int, price: float) -> float:
    if qty > 500:
        return qty * price * 0.85
    if qty > 100:
        return qty * price * 0.90
    return qty * price
''',
    },
    {
        "id": "merge_ranges",
        "spec_id": "BENCH-MERGE",
        "func": "merge_ranges",
        "signature": "def merge_ranges(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]",
        "intent": ("Merge half-open integer ranges [start, end). Ranges that overlap or touch "
                   "(one ends where the next starts) become one. Input may be unsorted; empty ranges "
                   "(start == end) are dropped. Return sorted, non-overlapping, non-touching ranges as tuples. "
                   "Every range has start <= end."),
        "examples": [
            {"args": [[[1, 3], [2, 6]]], "expected": [[1, 6]]},
            {"args": [[[8, 10], [1, 2]]], "expected": [[1, 2], [8, 10]]},
            {"args": [[]], "expected": []},
        ],
        "hidden": '''
def t(x): return [tuple(r) for r in impl.merge_ranges([tuple(r) for r in x])]
def test_overlap(): assert t([(1, 3), (2, 6)]) == [(1, 6)]
def test_touching(): assert t([(1, 3), (3, 5)]) == [(1, 5)]
def test_unsorted(): assert t([(8, 10), (1, 2), (2, 4)]) == [(1, 4), (8, 10)]
def test_contained(): assert t([(1, 10), (2, 3)]) == [(1, 10)]
def test_empty_ranges_dropped(): assert t([(5, 5), (1, 2)]) == [(1, 2)]
def test_gap_kept(): assert t([(1, 2), (4, 5)]) == [(1, 2), (4, 5)]
def test_empty(): assert t([]) == []
def test_returns_tuples(): assert all(isinstance(r, tuple) for r in impl.merge_ranges([(1, 2)]))
''',
        "reference": '''
def merge_ranges(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    out: list[list[int]] = []
    for s, e in sorted((s, e) for s, e in ranges if s < e):
        if out and s <= out[-1][1]:
            out[-1][1] = max(out[-1][1], e)
        else:
            out.append([s, e])
    return [tuple(r) for r in out]
''',
    },
    {
        "id": "dedupe",
        "spec_id": "BENCH-DEDUPE",
        "func": "dedupe",
        "signature": "def dedupe(items: list[str]) -> list[str]",
        "intent": ("Remove duplicates ignoring case (use str.casefold), keeping the first occurrence "
                   "with its original spelling, and keeping the original order."),
        "examples": [
            {"args": [["a", "b", "a"]], "expected": ["a", "b"]},
            {"args": [["Apple", "apple", "APPLE"]], "expected": ["Apple"]},
            {"args": [[]], "expected": []},
        ],
        "hidden": '''
def test_basic(): assert impl.dedupe(["a", "b", "a"]) == ["a", "b"]
def test_case(): assert impl.dedupe(["Apple", "apple"]) == ["Apple"]
def test_order(): assert impl.dedupe(["b", "a", "B", "c", "A"]) == ["b", "a", "c"]
def test_casefold(): assert impl.dedupe(["Straße", "STRASSE"]) == ["Straße"]
def test_no_mutation():
    x = ["a", "A"]; impl.dedupe(x); assert x == ["a", "A"]
def test_empty(): assert impl.dedupe([]) == []
''',
        "reference": '''
def dedupe(items: list[str]) -> list[str]:
    seen, out = set(), []
    for s in items:
        k = s.casefold()
        if k not in seen:
            seen.add(k)
            out.append(s)
    return out
''',
    },
    {
        "id": "duration",
        "spec_id": "BENCH-DURATION",
        "func": "parse_duration",
        "signature": "def parse_duration(text: str) -> int",
        "intent": ("Parse a duration like '1h30m', '45s' or '2h5s' into whole seconds. Units are h, m, s; "
                   "each appears at most once and in that order; amounts are non-negative integers; "
                   "no spaces. Anything else (empty string, wrong order, repeats, decimals, unknown units) "
                   "raises ValueError."),
        "examples": [
            {"args": ["1h30m"], "expected": 5400},
            {"args": ["45s"], "expected": 45},
            {"args": ["abc"], "raises": "ValueError"},
        ],
        "hidden": '''
import pytest
def test_hm(): assert impl.parse_duration("1h30m") == 5400
def test_s(): assert impl.parse_duration("45s") == 45
def test_hs(): assert impl.parse_duration("2h5s") == 7205
def test_big_minutes(): assert impl.parse_duration("90m") == 5400
def test_zero(): assert impl.parse_duration("0s") == 0
@pytest.mark.parametrize("bad", ["", "1m1h", "1h1h", "1.5h", "10", "5d", "1h 5m", "h", "-1s"])
def test_invalid(bad):
    with pytest.raises(ValueError):
        impl.parse_duration(bad)
''',
        "reference": '''
import re
_RE = re.compile(r"(?:(\\d+)h)?(?:(\\d+)m)?(?:(\\d+)s)?")
def parse_duration(text: str) -> int:
    m = _RE.fullmatch(text)
    if not text or not m or not any(m.groups()):
        raise ValueError(f"invalid duration: {text!r}")
    h, mi, s = (int(g) if g else 0 for g in m.groups())
    return h * 3600 + mi * 60 + s
''',
    },
    {
        "id": "rate_limit",
        "spec_id": "BENCH-RATE",
        "func": "allowed",
        "signature": "def allowed(timestamps: list[float], now: float, limit: int, window: float) -> bool",
        "intent": ("Sliding-window rate limit. Return True if a new request at time `now` is allowed: "
                   "fewer than `limit` earlier requests fall inside the window (now - window, now]. "
                   "A request exactly `window` seconds ago is outside. Timestamps may be unsorted and "
                   "never exceed now. limit >= 1, window > 0."),
        "examples": [
            {"args": [[], 10.0, 1, 5.0], "expected": True},
            {"args": [[9.0], 10.0, 1, 5.0], "expected": False},
            {"args": [[1.0, 2.0], 10.0, 2, 5.0], "expected": True},
        ],
        "hidden": '''
def test_empty(): assert impl.allowed([], 10.0, 1, 5.0) is True
def test_full(): assert impl.allowed([9.0], 10.0, 1, 5.0) is False
def test_old_ignored(): assert impl.allowed([1.0, 2.0], 10.0, 2, 5.0) is True
def test_exact_edge_outside(): assert impl.allowed([5.0], 10.0, 1, 5.0) is True
def test_just_inside(): assert impl.allowed([5.001], 10.0, 1, 5.0) is False
def test_at_now_inside(): assert impl.allowed([10.0], 10.0, 1, 5.0) is False
def test_unsorted(): assert impl.allowed([9.0, 1.0, 8.0], 10.0, 2, 5.0) is False
def test_under_limit(): assert impl.allowed([9.0, 8.0], 10.0, 3, 5.0) is True
''',
        "reference": '''
def allowed(timestamps: list[float], now: float, limit: int, window: float) -> bool:
    return sum(1 for t in timestamps if now - window < t <= now) < limit
''',
    },
    {
        "id": "split",
        "spec_id": "BENCH-SPLIT",
        "func": "split_cents",
        "signature": "def split_cents(cents: int, n: int) -> list[int]",
        "intent": ("Split an amount in cents between n people as evenly as possible. Shares add up exactly "
                   "to the amount, differ by at most one cent, and larger shares come first. "
                   "cents >= 0 and n >= 1."),
        "examples": [
            {"args": [100, 3], "expected": [34, 33, 33]},
            {"args": [6, 3], "expected": [2, 2, 2]},
            {"args": [0, 2], "expected": [0, 0]},
        ],
        "hidden": '''
def test_uneven(): assert impl.split_cents(100, 3) == [34, 33, 33]
def test_two_extra(): assert impl.split_cents(101, 3) == [34, 34, 33]
def test_fewer_cents_than_people(): assert impl.split_cents(2, 4) == [1, 1, 0, 0]
def test_one_person(): assert impl.split_cents(7, 1) == [7]
def test_zero(): assert impl.split_cents(0, 2) == [0, 0]
def test_large(): r = impl.split_cents(10**9 + 7, 10); assert sum(r) == 10**9 + 7 and max(r) - min(r) <= 1
''',
        "reference": '''
def split_cents(cents: int, n: int) -> list[int]:
    base, extra = divmod(cents, n)
    return [base + 1] * extra + [base] * (n - extra)
''',
    },
]

HIDDEN_PRELUDE = '''
import math
import impl
def close(a, b): return math.isclose(a, b, rel_tol=1e-9, abs_tol=1e-9)
'''
