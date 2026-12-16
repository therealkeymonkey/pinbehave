import json
import tomllib

import pytest

from pinbehave import init

pytest_plugins = ["pytester"]


def test_init_creates_and_is_idempotent(tmp_path):
    (tmp_path / "CLAUDE.md").write_text("# My project\n\nKeep this.\n")
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text(json.dumps({"permissions": {"allow": ["Bash(ls)"]}}))

    out = init.run(tmp_path, claude_code=True, precommit=True, ci=True)
    assert any("pyproject" in line for line in out)
    claude = (tmp_path / "CLAUDE.md").read_text()
    assert claude.startswith("# My project") and "Keep this." in claude
    assert "Never edit approved files" in claude and "specs/locked" in claude
    assert (tmp_path / "AGENTS.md").exists()
    settings = json.loads((tmp_path / ".claude" / "settings.json").read_text())
    assert settings["permissions"] == {"allow": ["Bash(ls)"]}
    cmds = [h["command"] for g in settings["hooks"]["PreToolUse"] + settings["hooks"]["PostToolUse"]
            for h in g["hooks"]]
    assert cmds == ["pinbehave hook pre-edit", "pinbehave hook pre-bash", "pinbehave hook post-edit"]
    assert (tmp_path / "specs" / "locked").is_dir()
    assert (tmp_path / ".pre-commit-config.yaml").exists()
    assert (tmp_path / ".github" / "workflows" / "pinbehave.yml").exists()

    init.run(tmp_path, claude_code=True, precommit=True, ci=True)  # second run changes nothing
    assert (tmp_path / "CLAUDE.md").read_text() == claude
    assert json.loads((tmp_path / ".claude" / "settings.json").read_text()) == settings
    assert (tmp_path / "pyproject.toml").read_text().count("[tool.pinbehave]") == 1


def test_instructions_cover_draft_format_and_options(tmp_path):
    init.run(tmp_path)
    text = (tmp_path / "CLAUDE.md").read_text()
    for needle in ['"sha256": null', '"raises": "ValueError"', "strategies=", "raises=(ValueError,)",
                   "don't call the function's own helpers"]:
        assert needle in text, needle


@pytest.mark.parametrize("before", [
    '[project]\nname = "a"\n',
    '[project]\nname = "a"\ndependencies = []\n',
    '[project]\nname = "a"\ndependencies = ["requests>=2"]\n',
    '[project]\nname = "a"\ndependencies = [\n    "requests>=2",\n]\n\n[tool.ruff]\nline-length = 100\n',
])
def test_init_adds_dependency_once(tmp_path, before):
    (tmp_path / "pyproject.toml").write_text(before)
    init.run(tmp_path)
    init.run(tmp_path)
    data = tomllib.loads((tmp_path / "pyproject.toml").read_text())
    deps = data["project"]["dependencies"]
    assert deps.count(init.REQUIREMENT) == 1
    assert "pinbehave" in data["tool"]


def test_precommit_hook_runs_on_every_commit(tmp_path):
    init.run(tmp_path, precommit=True)
    cfg = (tmp_path / ".pre-commit-config.yaml").read_text()
    assert "always_run: true" in cfg and "types:" not in cfg


def test_rules_forbid_forging_approval(tmp_path):
    init.run(tmp_path)
    assert "never write `approved_by`" in (tmp_path / "AGENTS.md").read_text()


def test_init_without_project_table_explains(tmp_path):
    out = init.run(tmp_path)
    assert any("no [project] table" in line for line in out)


def test_pytest_plugin_runs_specs_and_runtime_checks(pytester):
    pytester.makepyprojecttoml('[tool.pinbehave]\nmodules = ["calc"]\n')
    pytester.makepyfile(calc='''
from pinbehave import spec, requires, ensures
@spec("C-1", intent="absolute value", examples=False)
@ensures(lambda result: result >= 0)
def absval(x: int) -> int:
    return x if x > -5 else -x
''', test_calc='''
import pytest
from pinbehave import PostconditionError
from calc import absval
def test_runtime_contract_fires():
    with pytest.raises(PostconditionError):
        absval(-1)
''')
    result = pytester.runpytest("-p", "no:cacheprovider")
    result.assert_outcomes(passed=1, failed=1)
    result.stdout.fnmatch_lines(["*pinbehave[[]C-1[]]*", "*@ensures failed*"])

    off = pytester.runpytest("--no-pinbehave", "-p", "no:cacheprovider")
    off.assert_outcomes(failed=1)  # no spec items, and runtime checks are off
