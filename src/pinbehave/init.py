"""`pinbehave init`: config, agent instructions, hooks. Never overwrites user content."""

from __future__ import annotations

import json
import re
from importlib import resources
from pathlib import Path

from . import config

START, END = "<!-- pinbehave:start -->", "<!-- pinbehave:end -->"
REQUIREMENT = "pinbehave @ git+https://github.com/therealkeymonkey/pinbehave"


def _template(name: str) -> str:
    return resources.files("pinbehave.templates").joinpath(name).read_text()


def upsert_block(path: Path, block: str) -> str:
    """Insert the marked block, or replace an existing one. Returns what happened."""
    block = block.strip() + "\n"
    if not path.exists():
        path.write_text(block)
        return f"created {path.name}"
    text = path.read_text()
    pattern = re.compile(re.escape(START) + r".*?" + re.escape(END) + r"\n?", re.S)
    if pattern.search(text):
        new = pattern.sub(lambda _: block, text, count=1)
        if new == text:
            return f"{path.name} already up to date"
        path.write_text(new)
        return f"updated pinbehave section in {path.name}"
    sep = "" if text.endswith("\n\n") else ("\n" if text.endswith("\n") else "\n\n")
    path.write_text(text + sep + block)
    return f"added pinbehave section to {path.name}"


def merge_claude_settings(path: Path) -> str:
    ours = json.loads(_template("claude_settings.json"))
    data = {}
    if path.exists():
        try:
            data = json.loads(path.read_text() or "{}")
        except json.JSONDecodeError:
            return f"could not parse {path}; add the hooks by hand:\n{_template('claude_settings.json')}"
    hooks = data.setdefault("hooks", {})
    added = 0
    for event, groups in ours["hooks"].items():
        existing = hooks.setdefault(event, [])
        have = {h.get("command") for g in existing for h in g.get("hooks", [])}
        for g in groups:
            if not any(h["command"] in have for h in g["hooks"]):
                existing.append(g)
                added += 1
    if not added:
        return f"{path} already has the pinbehave hooks"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n")
    return f"added {added} pinbehave hook(s) to {path}"


def ensure_pyproject(root: Path) -> str:
    py = root / "pyproject.toml"
    if config.load(root).enabled:
        return "pyproject.toml already has [tool.pinbehave]"
    snippet = ('\n[tool.pinbehave]\n'
               '# modules whose @spec functions are checked; empty = scan the project for files using pinbehave\n'
               'modules = []\nlocked_dir = "specs/locked"\n')
    if py.exists():
        text = py.read_text()
        py.write_text(text + ("" if text.endswith("\n") else "\n") + snippet)
        return "added [tool.pinbehave] to pyproject.toml"
    py.write_text(snippet.lstrip())
    return "created pyproject.toml with [tool.pinbehave]"


def ensure_dependency(root: Path) -> str:
    """Add pinbehave to [project].dependencies, editing the text so comments and layout survive."""
    py = root / "pyproject.toml"
    text = py.read_text() if py.exists() else ""
    header = re.search(r"^\[project\][ \t]*$", text, re.M)
    if not header:
        return f"no [project] table in pyproject.toml; add {REQUIREMENT!r} to your dependencies"
    nxt = re.search(r"^\[", text[header.end():], re.M)
    end = header.end() + (nxt.start() if nxt else len(text) - header.end())
    section = text[header.end():end]
    if re.search(r"""["']pinbehave\b""", section):
        return "pinbehave is already a project dependency"
    deps = re.search(r"^dependencies\s*=\s*\[", section, re.M)
    if deps:
        at = header.end() + deps.end()
        after = text[at:].lstrip(" \t")[:1]
        if after == "]":
            insert = f'"{REQUIREMENT}"'
        elif after in ("\n", "\r"):
            insert = f'\n    "{REQUIREMENT}",'
        else:
            insert = f'"{REQUIREMENT}", '
        text = text[:at] + insert + text[at:]
    else:
        text = text[:header.end()] + f'\ndependencies = ["{REQUIREMENT}"]' + text[header.end():]
    py.write_text(text)
    return "added pinbehave to [project] dependencies"


def run(root: Path, *, claude_md: bool = True, agents_md: bool = True, claude_code: bool = False,
        precommit: bool = False, ci: bool = False) -> list[str]:
    out = [ensure_pyproject(root), ensure_dependency(root)]
    cfg = config.load(root)
    cfg.locked_path.mkdir(parents=True, exist_ok=True)
    keep = cfg.locked_path / ".gitkeep"
    if not keep.exists():
        keep.write_text("")
        out.append(f"created {cfg.locked_path.relative_to(root)}/")

    block = _template("agent_instructions.md").replace("$locked_dir", str(cfg.locked_dir))
    if claude_md:
        out.append(upsert_block(root / "CLAUDE.md", block))
    if agents_md:
        out.append(upsert_block(root / "AGENTS.md", block))
    if claude_code:
        out.append(merge_claude_settings(root / ".claude" / "settings.json"))
    if precommit:
        pc = root / ".pre-commit-config.yaml"
        hook = _template("precommit.yaml")
        if not pc.exists():
            pc.write_text("repos:\n" + hook)
            out.append("created .pre-commit-config.yaml")
        elif "pinbehave" in pc.read_text():
            out.append(".pre-commit-config.yaml already mentions pinbehave")
        else:
            out.append("add this under `repos:` in .pre-commit-config.yaml:\n" + hook)
    if ci:
        wf = root / ".github" / "workflows" / "pinbehave.yml"
        if wf.exists():
            out.append(f"{wf.relative_to(root)} already exists")
        else:
            wf.parent.mkdir(parents=True, exist_ok=True)
            from . import __version__
            wf.write_text(_template("github_workflow.yml").replace("{version}", __version__))
            out.append(f"created {wf.relative_to(root)}")
    return out
