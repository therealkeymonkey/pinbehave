import pytest
from hypothesis import strategies as st

from pinbehave import ensures, prop, requires, spec
from pinbehave import registry
from pinbehave.fuzz import InputGenerationError, find_counterexample


def test_finds_and_shrinks_violation():
    @spec("F-1", intent="non-negative")
    @requires(lambda x: x >= 0)
    @ensures(lambda result: result >= 0)
    def f(x: int) -> int:
        return x - 10

    v = find_counterexample(registry.get("F-1"))
    assert v.kind == "ensures"
    assert v.args == {"x": 0}  # minimal valid input
    assert v.result == -10


def test_boundaries_hit_exact_threshold():
    @spec("F-2", intent="discount over 100", boundaries={"qty": [100]})
    @requires(lambda qty: 0 <= qty <= 1_000_000)
    @ensures(lambda result, qty: qty > 100 or result == qty, desc="no discount at or below 100")
    def f(qty: int) -> float:
        return qty * 0.9 if qty >= 100 else qty

    v = find_counterexample(registry.get("F-2"))
    assert v is not None and v.args == {"qty": 100}


def test_unexpected_exception_reported_but_declared_one_allowed():
    @spec("F-3", intent="inverse")
    def inv(x: int) -> float:
        return 1 / x

    v = find_counterexample(registry.get("F-3"))
    assert v.kind == "exception" and "ZeroDivisionError" in v.error

    @spec("F-4", intent="inverse", raises=(ZeroDivisionError,))
    def inv2(x: int) -> float:
        return 1 / x

    assert find_counterexample(registry.get("F-4")) is None


def test_prop_receives_implementation():
    @spec("F-5", intent="sort")
    @prop(lambda f, xs: f(f(xs)) == f(xs))
    def not_sort(xs: list[int]) -> list[int]:
        return xs[::-1]

    v = find_counterexample(registry.get("F-5"))
    assert v.kind == "prop"
    assert len(v.args["xs"]) == 2  # shrunk to a two-element list


def test_input_mutation_does_not_corrupt_checks():
    @spec("F-6", intent="sorted copy")
    @ensures(lambda result, xs: sorted(xs) == result)
    def sorts_in_place(xs: list[int]) -> list[int]:
        xs.sort()
        return xs

    assert find_counterexample(registry.get("F-6")) is None


def test_overly_strict_requires_is_a_setup_error():
    @spec("F-7", intent="x")
    @requires(lambda x: x == 4321)
    def f(x: int) -> int:
        return x

    with pytest.raises(InputGenerationError):
        find_counterexample(registry.get("F-7"))


def test_custom_strategy_and_missing_hint():
    @spec("F-8", intent="x", strategies={"x": st.integers(4321, 4321)})
    @requires(lambda x: x == 4321)
    @ensures(lambda result: result == 4321)
    def f(x):
        return x

    assert find_counterexample(registry.get("F-8")) is None

    @spec("F-9", intent="x")
    def g(x):
        return x

    with pytest.raises(InputGenerationError, match="type hint"):
        find_counterexample(registry.get("F-9"))
