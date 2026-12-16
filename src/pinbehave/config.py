"""Project configuration from ``[tool.pinbehave]`` in pyproject.toml."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Config:
    root: Path
    modules: list[str] = field(default_factory=list)
    locked_dir: Path = Path("specs/locked")
    max_examples: int = 200
    audit_examples: int = 100
    enabled: bool = False  # True when pyproject has a [tool.pinbehave] table

    @property
    def locked_path(self) -> Path:
        return self.locked_dir if self.locked_dir.is_absolute() else self.root / self.locked_dir


def find_root(start: Path | None = None) -> Path:
    here = (start or Path.cwd()).resolve()
    for d in [here, *here.parents]:
        if (d / "pyproject.toml").exists() or (d / ".git").exists():
            return d
    return here


def load(start: Path | None = None) -> Config:
    root = find_root(start)
    cfg = Config(root=root)
    py = root / "pyproject.toml"
    if py.exists():
        data = tomllib.loads(py.read_text()).get("tool", {}).get("pinbehave")
        if data is not None:
            cfg.enabled = True
            cfg.modules = list(data.get("modules", []))
            cfg.locked_dir = Path(data.get("locked_dir", cfg.locked_dir))
            cfg.max_examples = int(data.get("max_examples", cfg.max_examples))
            cfg.audit_examples = int(data.get("audit_examples", cfg.audit_examples))
    return cfg
