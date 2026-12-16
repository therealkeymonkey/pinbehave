from __future__ import annotations

import json
import subprocess
import sys
import textwrap
import uuid
from pathlib import Path

import pytest

from specguard import lockfile, registry
from specguard.config import Config
from specguard.contracts import set_runtime_checks


@pytest.fixture(autouse=True)
def clean_registry():
    registry.clear()
    set_runtime_checks(False)
    yield
    registry.clear()
    set_runtime_checks(False)


class Project:
    """A throwaway project with one module and a locked-examples dir."""

    def __init__(self, root: Path):
        self.root = root
        self.module = f"mod_{uuid.uuid4().hex[:8]}"
        self.locked = root / "specs" / "locked"
        self.locked.mkdir(parents=True)
        (root / "pyproject.toml").write_text(
            f'[tool.specguard]\nmodules = ["{self.module}"]\nlocked_dir = "specs/locked"\n'
            "max_examples = 150\naudit_examples = 60\n")

    @property
    def cfg(self) -> Config:
        from specguard import config
        return config.load(self.root)

    def write_code(self, code: str) -> Path:
        path = self.root / f"{self.module}.py"
        path.write_text(textwrap.dedent(code))
        sys.modules.pop(self.module, None)
        return path

    def write_cases(self, spec_id: str, cases: list[dict], approve: bool = True) -> Path:
        path = lockfile.write_draft(self.locked, spec_id, cases)
        if approve:
            lockfile.approve(lockfile.load(path), "tester")
        return path

    def edit_locked(self, spec_id: str, fn) -> None:
        path = self.locked / f"{spec_id}.json"
        data = json.loads(path.read_text())
        fn(data)
        path.write_text(json.dumps(data))


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.syspath_prepend(str(tmp_path))
    p = Project(tmp_path)
    yield p
    sys.modules.pop(p.module, None)


# ------------------------------------------------------------------ git repos (diff, tamper, safety tests)

def git(root: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=root, check=True, capture_output=True)


class Repo(type(Path())):  # a Path with helpers
    def write(self, rel: str, code: str) -> None:
        p = self / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(code))

    def commit(self) -> None:
        git(self, "add", "-A")
        git(self, "commit", "-qm", "c")


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    git(tmp_path, "init", "-q")
    git(tmp_path, "config", "user.email", "t@t")
    git(tmp_path, "config", "user.name", "t")
    (tmp_path / "pyproject.toml").write_text("[project]\nname='x'\nversion='0'\n")
    return Repo(tmp_path)
