import pytest

from pinbehave import lockfile
from pinbehave.examples import run_cases, same


def test_same_tolerates_float_and_json_shapes():
    assert same(181.8, 101 * 2.0 * 0.9)
    assert same([1, 2], (1, 2))
    assert same({"a": 1}, {"a": 1.0})
    assert not same(True, 1)
    assert not same([1, 2], [2, 1])


def test_run_cases_expected_and_raises():
    def f(x):
        if x < 0:
            raise ValueError("neg")
        return x * 2

    res = run_cases(f, [{"args": [2], "expected": 4}, {"args": [-1], "raises": "ValueError"},
                        {"args": [3], "expected": 7}, {"args": [-1], "expected": 0}])
    assert [r.passed for r in res] == [True, True, False, False]
    assert res[3].error.startswith("ValueError")


def test_lock_lifecycle(tmp_path):
    path = lockfile.write_draft(tmp_path, "L-1", [{"args": [1], "expected": 2}])
    lf = lockfile.load(path)
    assert lf.status == lockfile.DRAFT
    lockfile.approve(lf, "jane")
    lf = lockfile.load(path)
    assert lf.status == lockfile.LOCKED and lf.approved_by == "jane"

    lf.cases[0]["expected"] = 3  # an agent "fixing" the test
    lf.save()
    assert lockfile.load(path).status == lockfile.TAMPERED

    lf.cases[0]["expected"] = 2
    lf.approved_by = "someone else"
    lf.save()
    assert lockfile.load(path).status == lockfile.TAMPERED


@pytest.mark.parametrize("cases,msg", [
    ([], "non-empty"),
    ([{"args": [1]}], "exactly one"),
    ([{"args": [1], "expected": 1, "raises": "X"}], "exactly one"),
    ([{"args": 1, "expected": 1}], "list"),
    ([{"args": [1], "expected": 1, "extra": 1}], "unknown"),
])
def test_case_validation(tmp_path, cases, msg):
    with pytest.raises(lockfile.LockFileError, match=msg):
        lockfile.write_draft(tmp_path, "L-2", cases)


def test_spec_id_must_be_safe_filename(tmp_path):
    with pytest.raises(lockfile.LockFileError):
        lockfile.path_for(tmp_path, "../etc/passwd")
