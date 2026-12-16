import io
import json

import jsonschema
import pytest

from pinbehave import cli, runner
from pinbehave.report import SCHEMA

CODE = '''
import math
from pinbehave import spec, requires, ensures, prop

@spec("P-1", intent="qty x price, 10% off over 100 units", boundaries={{"qty": [100]}})
@requires(lambda qty, price: 0 <= qty <= 10_000 and 0 <= price <= 1_000)
@ensures(lambda result, qty, price: 0 <= result <= qty * price + 1e-9)
@ensures(lambda result, qty, price: result >= 0.85 * qty * price - 1e-9)
@prop(lambda f, qty, price: math.isclose(f(qty, 2 * price), 2 * f(qty, price), abs_tol=1e-9))
def total(qty: int, price: float) -> float:
    return qty * price * 0.9 if qty {op} 100 else qty * price
'''
CASES = [{"args": [100, 2.0], "expected": 200.0, "note": "no discount at exactly 100"},
         {"args": [101, 2.0], "expected": 181.8}]


def _run(project):
    return runner.run(project.cfg)


def test_correct_code_passes(project):
    project.write_code(CODE.format(op=">"))
    project.write_cases("P-1", CASES)
    r = _run(project)
    assert r.ok and r.findings == [] and r.exit_code() == 0


def test_boundary_bug_reported_as_example_failure(project):
    project.write_code(CODE.format(op=">="))
    project.write_cases("P-1", CASES)
    r = _run(project)
    [f] = r.errors
    assert f.check == "example" and f.input == [100, 2.0] and f.got == 180.0
    assert f.hint == "no discount at exactly 100"
    assert f.intent.startswith("qty x price")
    assert r.exit_code() == 1


def test_lock_states(project):
    project.write_code(CODE.format(op=">"))
    r = _run(project)
    assert [f.check for f in r.errors] == ["lock"] and "no locked examples" in r.errors[0].message

    project.write_cases("P-1", CASES, approve=False)
    r = runner.check_entry(__import__("pinbehave").registry.get("P-1"), project.cfg)
    assert any("draft" in f.message for f in r)

    project.write_cases("P-1", CASES)
    project.edit_locked("P-1", lambda d: d["cases"][0].__setitem__("expected", 180.0))
    r = runner.check_entry(__import__("pinbehave").registry.get("P-1"), project.cfg)
    [f] = r
    assert f.check == "lock" and "changed after it was approved" in f.message


def test_json_report_matches_schema(project, capsys):
    project.write_code(CODE.format(op=">="))
    project.write_cases("P-1", CASES)
    code = cli.main(["check", "--json"])
    out = json.loads(capsys.readouterr().out)
    jsonschema.validate(out, SCHEMA)
    assert code == 1 and out["errors"] == 1
    assert len(json.dumps(out, indent=2).splitlines()) <= 30


def test_warnings_only_exit_code(project, capsys):
    project.write_code('''
from pinbehave import spec, prop, props
@spec("S-1", intent="sort")
@prop(props.idempotent)
def s(xs: list[int]) -> list[int]:
    return sorted(xs)
''')
    project.write_cases("S-1", [{"args": [[2, 1]], "expected": [1, 2]}])
    assert cli.main(["check"]) == 0  # warnings alone don't fail
    assert cli.main(["check", "--strict"]) == 1
    assert "stand-in 'identity'" in capsys.readouterr().out


def test_lock_refuses_non_interactive(project, monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("P-1\n"))
    assert cli.main(["lock", "P-1"]) == 2
    assert "human" in capsys.readouterr().err


def _hook(monkeypatch, event, payload):
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload)))
    return cli.main(["hook", event])


def test_pre_edit_hook_blocks_locked_files(project, monkeypatch, capsys):
    locked = project.write_cases("P-1", CASES)
    assert _hook(monkeypatch, "pre-edit", {"tool_name": "Edit", "tool_input": {"file_path": str(locked)},
                                           "cwd": str(project.root)}) == 2
    assert "Blocked" in capsys.readouterr().err
    assert _hook(monkeypatch, "pre-edit", {"tool_name": "Edit", "cwd": str(project.root),
                                           "tool_input": {"file_path": "specs/locked/P-1.json"}}) == 2
    assert _hook(monkeypatch, "pre-edit", {"tool_name": "Edit", "cwd": str(project.root),
                                           "tool_input": {"file_path": str(project.root / "x.py")}}) == 0


def test_post_edit_hook_feeds_back_failures(project, monkeypatch, capsys):
    path = project.write_code(CODE.format(op=">="))
    project.write_cases("P-1", CASES)
    payload = {"tool_name": "Edit", "tool_input": {"file_path": str(path)}, "cwd": str(project.root)}
    assert _hook(monkeypatch, "post-edit", payload) == 2
    err = capsys.readouterr().err
    assert '"check": "example"' in err
    assert _hook(monkeypatch, "post-edit", {"tool_input": {"file_path": "README.md"}}) == 0


def test_import_error_is_reported(project):
    project.write_code("import does_not_exist_xyz\n")
    r = _run(project)
    assert r.errors[0].check == "setup" and "could not import" in r.errors[0].message


def test_empty_modules_scans_the_project(project, capsys):
    (project.root / "pyproject.toml").write_text('[tool.pinbehave]\nmodules = []\n')
    project.write_code(CODE.format(op=">"))
    project.write_cases("P-1", CASES)
    assert cli.main(["check", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["specs"] == 1


def test_finding_no_specs_is_an_error(project, capsys):
    (project.root / "pyproject.toml").write_text('[tool.pinbehave]\nmodules = []\n')
    (project.root / "plain.py").write_text("def f(x):\n    return x\n")
    assert cli.main(["check", "--json"]) == 1
    [f] = json.loads(capsys.readouterr().out)["findings"]
    assert f["check"] == "setup" and "no @spec functions found in the project" in f["message"]
