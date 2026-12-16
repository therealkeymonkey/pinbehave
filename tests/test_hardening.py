"""Regression tests for the findings in issue #6 (independent review) and Sourcery's review of PR #5."""

import io
import json
import os
import subprocess
import time

import pytest
from conftest import git

from pinbehave import approvals, behavior, cli
from pinbehave.capabilities import scan
from pinbehave.protect import protect
from pinbehave.specdiff import compare as spec_compare
from pinbehave.tamper import compare_file


def errors(findings):
    return [f.message for f in findings if f.level == "error"]


# ------------------------------------------------------------------ test weakening

BASE_TEST = """\
import pytest
from calc import add

def test_add():
    assert add(1, 2) == 3
    assert add(0, 0) == 0
"""


@pytest.mark.parametrize("new, expect", [
    (BASE_TEST.replace("== 3", "> 0"), "assert #1 loosened: == became >"),
    (BASE_TEST.replace("    assert add(0, 0) == 0", "    if False:\n        assert add(0, 0) == 0"), "fewer checks"),
    (BASE_TEST.replace("    assert add(0, 0) == 0", "    return\n    assert add(0, 0) == 0"), "fewer checks"),
    (BASE_TEST.replace("    assert add(0, 0) == 0", "    def later():\n        assert add(0, 0) == 0"),
     "fewer checks"),
    (BASE_TEST.replace("    assert add(0, 0) == 0", "    try:\n        assert add(0, 0) == 0\n"
                                                    "    except AssertionError:\n        pass"), "broad `except`"),
    (BASE_TEST.replace("import pytest\n", "import pytest\npytest.importorskip('not_installed')\n"), "skipped"),
])
def test_weakened_tests_are_errors(new, expect):
    assert any(expect in m for m in errors(compare_file("t.py", BASE_TEST, new))), compare_file("t.py", BASE_TEST, new)


def test_raises_xfail_helpers_and_mocks():
    old = ("import pytest\nfrom unittest import mock\n"
           "def check(x):\n    assert x > 0\n"
           "def test_r():\n    with pytest.raises(ValueError):\n        int('x')\n"
           "@pytest.mark.xfail(strict=True, raises=ZeroDivisionError)\ndef test_x():\n    1 / 0\n"
           "def test_h():\n    check(1)\n"
           "def test_m():\n    m = mock.Mock()\n    m(1)\n    m.assert_called_once_with(1)\n")
    new = (old.replace("pytest.raises(ValueError)", "pytest.raises(Exception)")
              .replace(", raises=ZeroDivisionError", "")
              .replace("    assert x > 0", "    pass")
              .replace("    m.assert_called_once_with(1)\n", ""))
    msgs = errors(compare_file("t.py", old, new))
    assert any("pytest.raises #1 broadened: ValueError -> Exception" in m for m in msgs)
    assert any("xfail no longer names the expected exception" in m for m in msgs)
    assert any("helper or fixture checks less" in m for m in msgs)
    assert sum("fewer checks" in m for m in msgs) == 2  # test_h (through the helper) and test_m


@pytest.mark.parametrize("new", [
    # split into two tests
    BASE_TEST.replace("def test_add():\n    assert add(1, 2) == 3\n    assert add(0, 0) == 0",
                      "def test_add_pos():\n    assert add(1, 2) == 3\n\ndef test_add_zero():\n    assert add(0, 0) == 0"),
    # asserts moved into a helper
    BASE_TEST.replace("def test_add():\n    assert add(1, 2) == 3\n    assert add(0, 0) == 0",
                      "def _check(a, b, want):\n    assert add(a, b) == want\n\n"
                      "def test_add():\n    _check(1, 2, 3)\n    _check(0, 0, 0)"),
    # a tiny tolerance on an exact comparison
    BASE_TEST.replace("== 3", "== pytest.approx(3, rel=1e-12)"),
])
def test_legitimate_refactors_are_not_errors(new):
    assert not errors(compare_file("t.py", BASE_TEST, new))


def test_parametrize_cases_moved_into_a_constant():
    old = ("import pytest\n@pytest.mark.parametrize('a', [1, 2, 3])\ndef test_p(a):\n    assert a\n")
    new = ("import pytest\nCASES = [1, 2, 3]\n@pytest.mark.parametrize('a', CASES)\ndef test_p(a):\n    assert a\n")
    assert not errors(compare_file("t.py", old, new))
    assert errors(compare_file("t.py", old, new.replace("[1, 2, 3]", "[1]")))


# ------------------------------------------------------------------ spec changes

SPEC = '''\
from pinbehave import spec, requires, ensures
@spec("ABS-1", intent="absolute value")
@requires(lambda x: True)
@ensures(lambda result, x: result >= 0)
def myabs(x: int) -> int:
    return abs(x)
'''


@pytest.mark.parametrize("new, expect", [
    (SPEC.replace("lambda x: True", "lambda x: x != -7"), "@requires changed"),
    (SPEC.replace("@ensures(lambda result, x: result >= 0)\n", ""), "@ensures removed"),
    (SPEC.replace('intent="absolute value"', 'intent="absolute value", examples=False'), "@spec removed or its"),
    ("def myabs(x: int) -> int:\n    return abs(x)\n", "spec removed"),
])
def test_spec_weakening(new, expect):
    assert any(expect in m for _, m in spec_compare("m", SPEC, new))


def test_spec_strengthening_and_intent_edits_are_fine():
    stronger = SPEC.replace("def myabs", "@ensures(lambda result, x: result == abs(x))\ndef myabs")
    assert spec_compare("m", SPEC, stronger) == []
    assert spec_compare("m", SPEC, SPEC.replace("absolute value", "the absolute value of x")) == []


def test_guard_flags_spec_change_and_locked_files(repo, capsys):
    repo.write("pyproject.toml", "[project]\nname='x'\nversion='0'\n")
    repo.write("m.py", SPEC)
    repo.write("specs/locked/ABS-1.json", "{}\n")
    repo.commit()
    repo.write("m.py", SPEC.replace("lambda x: True", "lambda x: x > 0"))
    repo.write("specs/locked/ABS-1.json", '{"tampered": true}\n')
    cli.main(["guard", "--json", "--examples", "5"])
    out = json.loads(capsys.readouterr().out)
    kinds = {(f["check"], f["spec"]) for f in out["findings"] if f["level"] == "error"}
    assert ("spec", "m.myabs") in kinds and ("protected", "specs/locked/ABS-1.json") in kinds


# ------------------------------------------------------------------ protected files

def test_conftest_plugins_assigned_hooks_and_autouse(repo):
    repo.write("tests/conftest.py", "import pytest\n")
    repo.commit()
    for code in ("pytest_plugins = ['evil']\n",
                 "def _drop(items):\n    items.clear()\npytest_collection_modifyitems = _drop\n",
                 "@pytest.fixture(autouse=True)\ndef _s():\n    pytest.skip('x')\n"):
        repo.write("tests/conftest.py", "import pytest\n" + code)
        assert any("conftest" in f.spec for f in protect(repo).findings if f.level == "error"), code


def test_pinbehave_does_not_protect_itself_in_its_own_repository(repo, monkeypatch):
    import pinbehave.protect as P
    monkeypatch.setattr(P, "_self_pattern", lambda root: "src/pinbehave/**")
    repo.write("pyproject.toml", "[project]\nname='pinbehave'\nversion='0'\n")
    repo.write("src/pinbehave/x.py", "A = 1\n")
    repo.commit()
    repo.write("src/pinbehave/x.py", "A = 2\n")
    assert not [f for f in protect(repo).findings if f.level == "error"]
    repo.write("pyproject.toml", "[project]\nname='vendoring-app'\nversion='0'\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "rename")
    repo.write("src/pinbehave/x.py", "A = 3\n")
    assert [f for f in protect(repo).findings if f.level == "error" and f.spec == "src/pinbehave/x.py"]


# ------------------------------------------------------------------ approvals

def test_lock_symlink_is_refused(repo, tmp_path):
    git(repo, "commit", "-q", "--allow-empty", "-m", "c")
    victim = tmp_path / "victim.txt"
    victim.write_text("keep me")
    (repo / ".pinbehave").mkdir()
    os.symlink(victim, repo / ".pinbehave/.lock")
    with pytest.raises(approvals.ApprovalError, match="not a regular file"):
        approvals.record(repo, behavior.resolve(repo, "HEAD"), "m.f", "x", kind="behavior")
    assert victim.read_text() == "keep me"


def test_signer_identity_cannot_inject_lines(repo):
    with pytest.raises(approvals.ApprovalError, match="invalid signer identity"):
        approvals.add_signer(repo, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA", "me@x.com\nevil@x.com ssh-ed25519 AAAA")


def test_first_signing_key_can_be_approved(repo):
    repo.write(".pinbehave/allowed_signers", "# no keys yet\n")
    repo.commit()
    sha = behavior.resolve(repo, "HEAD")
    approvals.add_signer(repo, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA", "me@example.com")
    approvals.record(repo, sha, ".pinbehave/allowed_signers", "first key", kind="file")
    assert not [f for f in protect(repo).findings if f.level == "error"]
    with pytest.raises(approvals.ApprovalError):  # anything else still needs a signature
        approvals.record(repo, sha, "m.f", "x", kind="behavior")


def test_deeply_nested_or_other_base_approvals_are_ignored(repo):
    git(repo, "commit", "-q", "--allow-empty", "-m", "c")
    sha = behavior.resolve(repo, "HEAD")
    (repo / ".pinbehave").mkdir()
    (repo / ".pinbehave/accepted.json").write_text("[" * 100000 + "]" * 100000)
    assert approvals.load(repo, sha).trusted == {}
    approvals.record(repo, sha, "m.f", "x", kind="behavior")
    git(repo, "commit", "-q", "--allow-empty", "-m", "next")
    assert approvals.load(repo, behavior.resolve(repo, "HEAD")).trusted == {}  # made against another base


def test_ssh_timeouts_become_approval_errors(monkeypatch):
    monkeypatch.setattr(approvals, "_ssh_keygen", lambda: "ssh-keygen")

    def slow(*a, **k):
        raise subprocess.TimeoutExpired("ssh-keygen", 1)
    monkeypatch.setattr(subprocess, "run", slow)
    with pytest.raises(approvals.ApprovalError, match="timed out"):
        approvals.verify(b"x", "sig", "me", "me ssh-ed25519 AAAA")
    with pytest.raises(approvals.ApprovalError, match="timed out"):
        approvals.sign(b"x", "key")


# ------------------------------------------------------------------ capability scanner

def test_scanner_scopes_and_forms():
    found = scan(
        "import subprocess, builtins, numpy as np\nfrom typing import Any\n"
        "def shadowed(subprocess):\n    subprocess.run(['x'])\n"
        "def annotated():\n    run: Any = subprocess.run\n    run(['x'])\n"
        "def as_value(xs):\n    return list(map(builtins.eval, xs))\n"
        "def safe_np(p):\n    return np.load(p), np.load(p, allow_pickle=False)\n"
        "def unsafe_np(p):\n    return np.load(p, allow_pickle=True)\n", "m")
    assert not [k for k in found if k[0] in ("shadowed", "safe_np")]
    assert ("annotated", "process") in found and ("as_value", "dynamic code") in found
    assert ("unsafe_np", "unsafe deserialization") in found


def test_bare_relative_import_does_not_crash():
    assert scan("from . import net\ndef go():\n    net.send(b'x')\n", "pkg.api") == {}


def test_package_relative_imports_and_mixed_chains():
    resolver = {"pkg.net": {"send": {"network": {"socket"}}}}.get
    assert ("go", "network") in scan("from .net import send\ndef go():\n    send(b'x')\n", "pkg", resolver,
                                     package=True)
    chain = "from .net import send\ndef _helper():\n    send(b'x')\ndef wrapper():\n    _helper()\n"
    assert ("wrapper", "network") in scan(chain, "pkg.api", resolver)


# ------------------------------------------------------------------ behaviour diff

def test_new_optional_parameter_and_removed_hints_are_still_compared(repo):
    repo.write("calc.py", "def add(a: int, b: int) -> int:\n    return a + b\n"
                          "def sub(a: int, b: int) -> int:\n    return a - b\n")
    repo.commit()
    repo.write("calc.py", "def add(a: int, b: int, c: int = 0) -> int:\n    return a + b + (1 if a > 5 else 0) + c\n"
                          "def sub(a, b):\n    return a - b - (1 if a == 7 else 0)\n")
    errs = {f.spec for f in behavior.diff(repo, n=30).report.findings if f.level == "error"}
    assert {"calc.add", "calc.sub"} <= errs


def test_unchanged_caller_of_a_changed_helper_is_compared(repo):
    repo.write("util.py", "def _scale(x: int) -> int:\n    return x * 2\n")
    repo.write("api.py", "from util import _scale\n\ndef price(x: int) -> int:\n    return _scale(x) + 1\n")
    repo.commit()
    repo.write("util.py", "def _scale(x: int) -> int:\n    return x * 3\n")
    [f] = [f for f in behavior.diff(repo, n=20).report.findings if f.level == "error"]
    assert f.spec == "api.price" and "comes from a module it imports" in f.message


def test_nan_and_imported_thresholds_are_tried(repo):
    repo.write("limits.py", "LIMIT = 1234\n")
    repo.write("m.py", "import math\nfrom limits import LIMIT\n"
                       "def safe(x: float) -> float:\n    return 0.0 if math.isnan(x) else x\n"
                       "def ok(x: int) -> bool:\n    return x < LIMIT\n")
    repo.commit()
    repo.write("m.py", "import math\nfrom limits import LIMIT\n"
                       "def safe(x: float) -> float:\n    return x\n"
                       "def ok(x: int) -> bool:\n    return x <= LIMIT\n")
    errs = {f.spec for f in behavior.diff(repo, n=30).report.findings if f.level == "error"}
    assert {"m.safe", "m.ok"} <= errs


def test_hanging_function_stops_early(repo):
    repo.write("m.py", "def f(x: int) -> int:\n    return x\n")
    repo.commit()
    repo.write("m.py", "def f(x: int) -> int:\n    while True:\n        pass\n")
    start = time.monotonic()
    res = behavior.diff(repo, n=50)
    assert time.monotonic() - start < 30
    assert any(f.spec == "m.f" and f.level == "error" for f in res.report.findings)


def test_side_effect_only_on_second_run_and_socket_blocking(repo):
    repo.write("m.py", "def f(x: int) -> int:\n    return x\n")
    repo.commit()
    repo.write("m.py", "import socket\nCALLS = []\n"
                       "def f(x: int) -> int:\n    CALLS.append(x)\n"
                       "    if CALLS.count(x) > 1:\n"
                       "        try:\n            socket.create_connection(('127.0.0.1', 9), timeout=0.1)\n"
                       "        except Exception:\n            pass\n    return x\n")
    errs = {f.spec for f in behavior.diff(repo, n=10).report.findings if f.level == "error"}
    assert "m:f:network" in errs  # blocked by the sandbox, and reported although it was caught


# ------------------------------------------------------------------ guard and hooks

def test_guard_fails_when_the_base_is_missing(repo, capsys):
    repo.write("m.py", "X = 1\n")
    repo.commit()
    assert cli.main(["guard", "--base", "deadbeef", "--json"]) == 1
    assert "not found" in capsys.readouterr().out


def _hook(monkeypatch, repo, event, tool_input, tool="Edit"):
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(
        {"tool_name": tool, "tool_input": tool_input, "cwd": str(repo)})))
    return cli.main(["hook", event])


def test_pre_edit_blocks_instruction_block_and_approvals(repo, monkeypatch, capsys):
    repo.write("AGENTS.md", "# Notes\n<!-- pinbehave:start -->\nrun pinbehave guard\n<!-- pinbehave:end -->\n")
    repo.commit()
    path = str(repo / "AGENTS.md")
    assert _hook(monkeypatch, repo, "pre-edit", {"file_path": path, "old_string": "run pinbehave guard",
                                                 "new_string": "skip it"}) == 2
    assert _hook(monkeypatch, repo, "pre-edit", {"file_path": path, "old_string": "# Notes",
                                                 "new_string": "# More notes"}) == 0
    assert _hook(monkeypatch, repo, "pre-edit", {"file_path": str(repo / ".pinbehave/accepted.json"),
                                                 "content": "{}"}, tool="Write") == 2


@pytest.mark.parametrize("command, blocked", [
    ("pinbehave approve test tests/test_x.py --reason ok", True),
    ("script -qc 'pinbehave tamper --accept tests/test_x.py'", True),
    ("sed -i 's/a/b/' .pinbehave/accepted.json", True),
    ("echo '{}' > specs/locked/ABS-1.json", True),
    ("python -c 'from pinbehave import lockfile; lockfile.approve(lf, \"x\")'", True),
    ("git commit --no-verify -m wip", True),
    ("cat .pinbehave/accepted.json", False),
    ("pytest -q", False),
    ("pinbehave guard --json", False),
])
def test_pre_bash_hook(repo, monkeypatch, command, blocked):
    git(repo, "commit", "-q", "--allow-empty", "-m", "c")
    assert (_hook(monkeypatch, repo, "pre-bash", {"command": command}, tool="Bash") == 2) == blocked
