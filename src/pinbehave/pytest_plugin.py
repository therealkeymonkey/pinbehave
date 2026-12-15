"""pytest plugin: one test item per spec, runtime contract checks during tests.

Active automatically in projects whose pyproject.toml has ``[tool.pinbehave]``
(or with ``--pinbehave``); turn off with ``--no-pinbehave``.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from . import config as sg_config
from . import registry, runner
from .contracts import runtime_checks_enabled, set_runtime_checks
from .report import Finding, Report

_STATE_KEY = pytest.StashKey[dict[str, Any]]()


def pytest_addoption(parser: pytest.Parser) -> None:
    group = parser.getgroup("pinbehave")
    group.addoption("--pinbehave", action="store_true", help="run pinbehave checks as test items")
    group.addoption("--no-pinbehave", action="store_true", help="disable pinbehave checks")
    group.addoption("--pinbehave-json", metavar="PATH", help="write the pinbehave JSON report to PATH")


def _enabled(config: pytest.Config, cfg: sg_config.Config) -> bool:
    if config.getoption("--no-pinbehave"):
        return False
    return bool(config.getoption("--pinbehave") or cfg.enabled)


def pytest_configure(config: pytest.Config) -> None:
    cfg = sg_config.load(Path(str(config.invocation_params.dir)))
    enabled = _enabled(config, cfg)
    config.stash[_STATE_KEY] = {"cfg": cfg, "enabled": enabled, "report": Report(),
                                "runtime_before": runtime_checks_enabled()}
    if enabled:
        set_runtime_checks(True)


def pytest_unconfigure(config: pytest.Config) -> None:
    state = config.stash.get(_STATE_KEY, None)
    if state:
        set_runtime_checks(state["runtime_before"])


class SpecFailure(Exception):
    pass


class SpecItem(pytest.Item):
    def __init__(self, *, entry: registry.SpecEntry | None, setup_findings: list[Finding] | None = None,
                 **kw: Any) -> None:
        super().__init__(**kw)
        self.entry = entry
        self.setup_findings = setup_findings or []
        self.findings: list[Finding] = []

    def runtest(self) -> None:
        state = self.config.stash[_STATE_KEY]
        if self.entry is None:
            self.findings = self.setup_findings
        else:
            set_runtime_checks(False)
            try:
                self.findings = runner.check_entry(self.entry, state["cfg"])
            finally:
                set_runtime_checks(True)
            state["report"].specs_checked += 1
        state["report"].findings += self.findings
        if any(f.level == "error" for f in self.findings):
            raise SpecFailure()

    def repr_failure(self, excinfo: pytest.ExceptionInfo[BaseException], style: Any = None) -> str:
        if isinstance(excinfo.value, SpecFailure):
            return Report(findings=self.findings, specs_checked=1 if self.entry else 0).to_text()
        return super().repr_failure(excinfo)

    def reportinfo(self) -> tuple[Path, int | None, str]:
        if self.entry is not None and self.entry.location:
            file, _, line = self.entry.location.rpartition(":")
            return Path(file), int(line) - 1, self.name
        return self.path, None, self.name


@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(session: pytest.Session, config: pytest.Config, items: list[pytest.Item]) -> None:
    state = config.stash[_STATE_KEY]
    if not state["enabled"]:
        return
    cfg = state["cfg"]
    problems = runner.import_targets(cfg, runner.default_targets(cfg))
    if problems:
        items.append(SpecItem.from_parent(session, name="pinbehave[import]", entry=None, setup_findings=problems))
    for entry in registry.all_specs():
        items.append(SpecItem.from_parent(session, name=f"pinbehave[{entry.id}]", entry=entry))


def pytest_terminal_summary(terminalreporter: Any, exitstatus: int, config: pytest.Config) -> None:
    state = config.stash.get(_STATE_KEY, None)
    if not state or not state["enabled"]:
        return
    warns = state["report"].warnings
    if warns:
        terminalreporter.section("pinbehave warnings")
        terminalreporter.write_line(Report(findings=warns).to_text().rsplit("\n", 1)[0])


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    state = session.config.stash.get(_STATE_KEY, None)
    if not state or not state["enabled"]:
        return
    path = session.config.getoption("--pinbehave-json")
    if path:
        Path(path).write_text(state["report"].to_json(indent=2) + "\n")
