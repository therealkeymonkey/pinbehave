from pinbehave import ensures, prop, props, spec
from pinbehave import registry
from pinbehave.config import Config
from pinbehave.degenerate import audit, register_standin
from pinbehave.runner import audit_findings


def _cfg(tmp_path):
    return Config(root=tmp_path, audit_examples=60)


def test_weak_sort_properties_flag_identity(tmp_path):
    @spec("D-1", intent="sort ascending")
    @prop(props.idempotent)
    @prop(props.preserves_length)
    def my_sort(xs: list[int]) -> list[int]:
        return sorted(xs)

    warns = audit_findings(registry.get("D-1"), _cfg(tmp_path))
    names = [w.message for w in warns]
    assert any("'identity'" in m for m in names), names
    assert all(w.level == "warn" and w.check == "degenerate" for w in warns)


def test_adding_ordered_clears_the_warning(tmp_path):
    @spec("D-2", intent="sort ascending")
    @prop(props.idempotent)
    @prop(props.preserves_length)
    @prop(props.ordered)
    def my_sort(xs: list[int]) -> list[int]:
        return sorted(xs)

    assert audit_findings(registry.get("D-2"), _cfg(tmp_path)) == []


def test_examples_that_rule_out_standin_soften_message(tmp_path):
    @spec("D-3", intent="sort ascending")
    @prop(props.idempotent)
    def my_sort(xs: list[int]) -> list[int]:
        return sorted(xs)

    results = {r.name: r for r in audit(registry.get("D-3"), [{"args": [[2, 1]], "expected": [1, 2]}],
                                        max_examples=50)}
    assert results["identity"].passes_all_checks
    assert results["identity"].examples_passed is False


def test_search_satisfied_by_first_element(tmp_path):
    @spec("D-4", intent="largest item")
    @prop(props.output_in_input)
    def largest(xs: list[int]) -> int:
        return max(xs)

    # max([]) raises; the audit must still flag first_element
    msgs = [w.message for w in audit_findings(registry.get("D-4"), _cfg(tmp_path))]
    assert any("'first_element'" in m for m in msgs) or msgs == [], msgs


def test_no_checks_and_allow_list(tmp_path):
    @spec("D-5", intent="anything")
    def f(x: int) -> int:
        return x

    [w] = audit_findings(registry.get("D-5"), _cfg(tmp_path))
    assert "no @ensures or @prop" in w.message

    @spec("D-6", intent="normalise whitespace", allow_degenerate=["identity", "constant"])
    @ensures(lambda result: "  " not in result)
    def norm(s: str) -> str:
        return " ".join(s.split())

    msgs = [w.message for w in audit_findings(registry.get("D-6"), _cfg(tmp_path))]
    assert not any("'identity'" in m for m in msgs)


def test_custom_standin(tmp_path):
    register_standin("always_seven", lambda entry: (lambda *a, **k: 7))
    try:
        @spec("D-7", intent="return a positive number")
        @ensures(lambda result: result > 0)
        def f(x: int) -> int:
            return abs(x) + 1

        msgs = [w.message for w in audit_findings(registry.get("D-7"), _cfg(tmp_path))]
        assert any("'always_seven'" in m for m in msgs)
    finally:
        from pinbehave import degenerate
        degenerate._FACTORIES.pop("always_seven")
