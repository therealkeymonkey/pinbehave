import pytest

from pinbehave import (PostconditionError, PreconditionError, ensures, prop, props, requires,
                       set_runtime_checks, spec)
from pinbehave import registry
from pinbehave.contracts import ContractSignatureError, call_pred


def test_registers_contracts_in_source_order():
    @spec("A-1", intent="double")
    @requires(lambda x: x >= 0)
    @ensures(lambda result, x: result == 2 * x)
    @ensures(lambda result: result >= 0, desc="non-negative")
    @prop(props.idempotent)
    def double(x: int) -> int:
        return 2 * x

    e = registry.get("A-1")
    assert e.intent == "double"
    assert [c.source for c in e.ensures] == ["lambda result, x: result == 2 * x", "non-negative"]
    assert [c.source for c in e.props] == ["idempotent"]
    assert e.fn.__name__ == "double"
    assert double(3) == 6


def test_contract_above_spec_is_attached():
    @ensures(lambda result: result > 0)
    @spec("A-2", intent="one")
    def one() -> int:
        return 1

    assert len(registry.get("A-2").ensures) == 1


def test_runtime_checks_only_when_enabled():
    @spec("A-3", intent="bad")
    @requires(lambda x: x >= 0)
    @ensures(lambda result: result >= 0)
    def bad(x: int) -> int:
        return x - 10

    assert bad(1) == -9  # off by default
    set_runtime_checks(True)
    with pytest.raises(PostconditionError, match="A-3"):
        bad(1)
    with pytest.raises(PreconditionError):
        bad(-1)


def test_duplicate_id_rejected():
    @spec("A-4", intent="x")
    def f(x: int) -> int:
        return x

    with pytest.raises(registry.DuplicateSpecError):
        @spec("A-4", intent="y")
        def g(x: int) -> int:
            return x


def test_empty_intent_and_unknown_params_rejected():
    with pytest.raises(ValueError):
        spec("A-5", intent="  ")
    with pytest.raises(ValueError, match="not a parameter"):
        @spec("A-6", intent="x", boundaries={"nope": [1]})
        def f(x: int) -> int:
            return x


def test_call_pred_binding():
    assert call_pred(lambda result, b: result == b, {"a": 1, "b": 2}, result=2)
    assert call_pred(lambda f, a: f(a) == 2, {"a": 1}, f=lambda a: a + 1)
    assert call_pred(props.preserves_length, {"xs": [1, 2]}, f=sorted)
    with pytest.raises(ContractSignatureError, match="missing"):
        call_pred(lambda missing: True, {"a": 1})
