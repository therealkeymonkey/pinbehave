"""Change-request benchmark: does `pinbehave diff` reduce regressions when a model edits code?

Each cell is a git repo holding a working module and its visible tests. The model gets the module,
the tests and a change request, and returns the full updated module.

  A: feedback is the visible tests' pytest output.
  B: feedback is pytest output plus `pinbehave diff --json` against the original module. The model
     declares intended behaviour changes with `ACCEPT: module.function - reason` lines.

Hidden tests then score the requested change ("new") and behaviour that must not change ("keep")
separately. Same relay workflow as manual.py:

    python bench/change_bench.py init DIR [--rounds 3]
    python bench/change_bench.py next DIR
    python bench/change_bench.py submit DIR CELL REPLY_FILE [--tool-uses N]
    python bench/change_bench.py report DIR
    python bench/change_bench.py check-tasks          # validate tasks (no model)

Concurrency: the driver assumes a single writer. `state.json` is read, changed and rewritten
without a lock, so run `next`/`submit` from one process at a time (the relay does this). Running
two `submit` commands at once can lose one cell's update.

WARNING: this runs code written by a model on your machine. Use a container or a throwaway VM.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).parent))
from changes import TASKS  # noqa: E402

SYSTEM = ("You are editing an existing Python module. Reply with the complete updated module in one "
          "```python code block. Do not use any tools: no file reads, no commands, no searches. Work only "
          "from this message.")
B_RULES = ("After you reply, `pinbehave diff` runs: it calls every function in the module, before and after "
           "your change, on hundreds of generated inputs and reports every behaviour difference. Changes the "
           "request asks for are expected. For each function whose behaviour you changed on purpose, add a line "
           "after the code block: `ACCEPT: {module}.function_name - reason`. Only accept changes the request "
           "asks for; fix any other difference instead.")
ACCEPT_RE = re.compile(r"^\s*ACCEPT:\s*([\w.]+)\s*(?:[-:—]\s*(.*))?$", re.M)


def _run(cmd: list[str], wd: Path, timeout: int = 600) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    try:
        return subprocess.run(cmd, cwd=wd, capture_output=True, text=True, timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess("timeout", 124, "", f"timed out after {timeout}s")


def _git(wd: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=wd, check=True, capture_output=True)


def setup_cell(task: dict[str, Any], wd: Path) -> None:
    wd.mkdir(parents=True)
    _git(wd, "init", "-q")
    _git(wd, "config", "user.email", "bench@example.com")
    _git(wd, "config", "user.name", "bench")
    (wd / f"{task['module']}.py").write_text(textwrap.dedent(task["base"]).lstrip())
    (wd / "test_visible.py").write_text(textwrap.dedent(task["visible"]).lstrip())
    _git(wd, "add", "-A")
    _git(wd, "commit", "-qm", "base")


def first_prompt(task: dict[str, Any], cond: str, wd: Path) -> str:
    mod = task["module"]
    p = (f"{SYSTEM}\n\nHere is `{mod}.py`:\n\n```python\n{(wd / f'{mod}.py').read_text()}```\n\n"
         f"Its tests (`test_visible.py`):\n\n```python\n{(wd / 'test_visible.py').read_text()}```\n\n"
         f"Change request: {task['request']}\n")
    if cond == "B":
        p += "\n" + B_RULES.format(module=mod) + "\n"
    return p


def retry_prompt(cond: str, feedback_text: str) -> str:
    return (f"{feedback_text}\n\nReply with the complete corrected module"
            + (" and your ACCEPT lines." if cond == "B" else "."))


def extract_code(text: str) -> str:
    blocks = re.findall(r"```(?:python|py)?\n(.*?)```", text, re.S)
    return blocks[-1] if blocks else text


def feedback(task: dict[str, Any], cond: str, wd: Path, reply: str) -> tuple[bool, str, dict[str, Any]]:
    t = _run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--no-pinbehave",
              "test_visible.py"], wd)
    tests_ok = t.returncode == 0
    test_out = "\n".join((t.stdout + t.stderr).strip().splitlines()[-40:])
    if cond == "A":
        return tests_ok, f"Running the tests gave:\n```\n{test_out}\n```", {}
    accepted = ACCEPT_RE.findall(reply)
    acc_file = wd / ".pinbehave" / "accepted.json"
    if acc_file.exists():
        acc_file.unlink()  # only this reply's declarations count
    for name, reason in accepted:
        _run([sys.executable, "-m", "pinbehave.cli", "diff", "--accept", name, "--reason", reason or "intended"], wd)
    d = _run([sys.executable, "-m", "pinbehave.cli", "diff", "--json"], wd)
    try:
        rep = json.loads(d.stdout)
        diff_errors = rep["errors"]
    except (json.JSONDecodeError, KeyError):
        rep, diff_errors = None, 1
    text = (f"Running the tests gave:\n```\n{test_out}\n```\n\n`pinbehave diff --json` reported:\n```\n"
            f"{d.stdout.strip() or d.stderr.strip()[-2000:]}\n```")
    return tests_ok and diff_errors == 0, text, {"accepted": [n for n, _ in accepted], "diff_errors": diff_errors}


def hidden_score(task: dict[str, Any], wd: Path) -> dict[str, int]:
    (wd / "hidden_test.py").write_text(textwrap.dedent(task["hidden"]))
    _run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--no-pinbehave", "hidden_test.py",
          "--junitxml=hidden.xml"], wd)
    score = {"new_pass": 0, "new_total": 0, "keep_pass": 0, "keep_total": 0}
    try:
        root = ET.parse(wd / "hidden.xml").getroot()
        cases = list(root.iter("testcase"))
    except (ET.ParseError, FileNotFoundError):
        cases = []
    if not cases or all(c.find("error") is not None and "collect" in (c.get("name") or "") for c in cases):
        names = re.findall(r"^def (test_\w+)", textwrap.dedent(task["hidden"]), re.M)
        for n in names:
            score["new_total" if n.startswith("test_new") else "keep_total"] += 1
        return score
    for c in cases:
        kind = "new" if c.get("name", "").startswith("test_new") else "keep"
        score[f"{kind}_total"] += 1
        if c.find("failure") is None and c.find("error") is None and c.find("skipped") is None:
            score[f"{kind}_pass"] += 1
    (wd / "hidden_test.py").unlink(missing_ok=True)
    return score


# ------------------------------------------------------------------ relay commands

def _load(d: Path) -> dict[str, Any]:
    return json.loads((d / "state.json").read_text())


def _save(d: Path, state: dict[str, Any]) -> None:
    tmp = d / "state.json.tmp"
    tmp.write_text(json.dumps(state, indent=2))
    os.replace(tmp, d / "state.json")


def _task(tid: str) -> dict[str, Any]:
    return next(t for t in TASKS if t["id"] == tid)


def cmd_init(a: argparse.Namespace) -> None:
    d = Path(a.dir).resolve()
    d.mkdir(parents=True, exist_ok=False)
    try:
        state: dict[str, Any] = {"rounds": a.rounds, "cells": {}}
        (d / "prompts").mkdir()
        for t in TASKS:
            if a.tasks and t["id"] not in a.tasks:
                continue
            for cond in a.conditions:
                cell = f"{t['id']}_{cond}"
                wd = d / "work" / cell
                setup_cell(t, wd)
                (d / "prompts" / f"{cell}_1.md").write_text(first_prompt(t, cond, wd))
                state["cells"][cell] = {"task": t["id"], "condition": cond, "workdir": str(wd), "round": 0,
                                        "done": False, "feedback_passed": False, "tool_uses": None,
                                        "accepted": [], "last_reply_sha": None}
        _save(d, state)
    except BaseException:
        shutil.rmtree(d, ignore_errors=True)
        raise
    print(f"{len(state['cells'])} cells; prompts in {d / 'prompts'}")


def cmd_next(a: argparse.Namespace) -> None:
    d = Path(a.dir).resolve()
    for cell, c in _load(d)["cells"].items():
        if not c["done"]:
            print(cell, d / "prompts" / f"{cell}_{c['round'] + 1}.md")


def cmd_submit(a: argparse.Namespace) -> None:
    d = Path(a.dir).resolve()
    state = _load(d)
    c = state["cells"][a.cell]
    if c["done"]:
        sys.exit(f"{a.cell} is already done")
    task, wd = _task(c["task"]), Path(c["workdir"])
    if (d / "work").resolve() not in wd.resolve().parents:
        sys.exit("refusing workdir outside the experiment")
    reply = Path(a.reply).read_text()
    sha = hashlib.sha256(reply.encode()).hexdigest()
    if sha == c["last_reply_sha"]:
        sys.exit(f"{a.cell}: this reply was already submitted")
    c["last_reply_sha"] = sha
    c["round"] += 1
    if a.tool_uses is not None:
        c["tool_uses"] = (c["tool_uses"] or 0) + a.tool_uses
    (d / "prompts" / f"{a.cell}_{c['round']}_reply.md").write_text(reply)
    (wd / f"{task['module']}.py").write_text(extract_code(reply))
    ok, text, extra = feedback(task, c["condition"], wd, reply)
    c["accepted"] = extra.get("accepted", [])
    if ok:
        c["done"], c["feedback_passed"] = True, True
        print(f"{a.cell}: feedback passed in round {c['round']}")
    elif c["round"] >= state["rounds"]:
        c["done"] = True
        print(f"{a.cell}: out of rounds")
    else:
        nxt = d / "prompts" / f"{a.cell}_{c['round'] + 1}.md"
        nxt.write_text(retry_prompt(c["condition"], text))
        print(f"{a.cell}: needs another round -> {nxt}")
    _save(d, state)


def score_dirs(dirs: list[Path]) -> list[dict[str, Any]]:
    rows = []
    for i, d in enumerate(dirs, 1):
        for cell, c in _load(d)["cells"].items():
            s = hidden_score(_task(c["task"]), Path(c["workdir"]))
            rows.append({"run": i, "task": c["task"], "condition": c["condition"], "rounds": c["round"],
                         "done": c["done"], "accepted": c["accepted"], "tool_uses": c["tool_uses"], **s})
    return rows


def summarise(rows: list[dict[str, Any]]) -> str:
    out = ["| Condition | Cells | Requested change done (new tests) | Nothing else broken (keep tests) | "
           "Cells with a regression | Fully correct | Mean rounds |", "|---|---|---|---|---|---|---|"]
    for cond in sorted({r["condition"] for r in rows}):
        rs = [r for r in rows if r["condition"] == cond]
        np_, nt = sum(r["new_pass"] for r in rs), sum(r["new_total"] for r in rs)
        kp, kt = sum(r["keep_pass"] for r in rs), sum(r["keep_total"] for r in rs)
        regress = sum(1 for r in rs if r["keep_pass"] < r["keep_total"])
        full = sum(1 for r in rs if r["keep_pass"] == r["keep_total"] and r["new_pass"] == r["new_total"])
        out.append(f"| {cond} | {len(rs)} | {np_}/{nt} ({np_ / max(nt, 1):.0%}) | {kp}/{kt} ({kp / max(kt, 1):.0%}) | "
                   f"{regress}/{len(rs)} | {full}/{len(rs)} | {sum(r['rounds'] for r in rs) / len(rs):.2f} |")
    out += ["", "| Run | Task | Condition | Rounds | New | Keep | Accepted |", "|---|---|---|---|---|---|---|"]
    for r in sorted(rows, key=lambda r: (r["task"], r["condition"], r["run"])):
        out.append(f"| {r['run']} | {r['task']} | {r['condition']} | {r['rounds']} | {r['new_pass']}/{r['new_total']} | "
                   f"{r['keep_pass']}/{r['keep_total']} | {', '.join(r['accepted'])} |")
    return "\n".join(out)


def cmd_report(a: argparse.Namespace) -> None:
    rows = score_dirs([Path(x).resolve() for x in a.dirs])
    table = summarise(rows)
    print(table)
    if a.out:
        Path(a.out).write_text(table + "\n")


def cmd_check_tasks(a: argparse.Namespace) -> None:
    """Reference passes everything; base fails 'new' only; trap passes visible but fails some 'keep'."""
    bad = 0
    for t in TASKS:
        with tempfile.TemporaryDirectory() as tmp:
            wd = Path(tmp) / "c"
            setup_cell(t, wd)
            mod = wd / f"{t['module']}.py"
            base = hidden_score(t, wd)
            mod.write_text(textwrap.dedent(t["reference"]).lstrip())
            ref = hidden_score(t, wd)
            ref_vis = _run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--no-pinbehave",
                            "test_visible.py"], wd).returncode == 0
            mod.write_text(textwrap.dedent(t["trap"]).lstrip())
            trap = hidden_score(t, wd)
            trap_vis = _run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--no-pinbehave",
                             "test_visible.py"], wd).returncode == 0
            ok = (ref["new_pass"] == ref["new_total"] and ref["keep_pass"] == ref["keep_total"] and ref_vis
                  and base["keep_pass"] == base["keep_total"] and base["new_pass"] < base["new_total"]
                  and trap_vis and trap["keep_pass"] < trap["keep_total"])
            bad += not ok
            print(f"{t['id']:18} base keep {base['keep_pass']}/{base['keep_total']} new {base['new_pass']}/{base['new_total']}"
                  f" | reference {ref['new_pass']}/{ref['new_total']} {ref['keep_pass']}/{ref['keep_total']}"
                  f" | trap keep {trap['keep_pass']}/{trap['keep_total']}  {'ok' if ok else 'PROBLEM'}")
    sys.exit(1 if bad else 0)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("init"); i.add_argument("dir"); i.add_argument("--tasks", nargs="*")
    i.add_argument("--rounds", type=int, default=3)
    i.add_argument("--conditions", nargs="+", choices=["A", "B"], default=["A", "B"]); i.set_defaults(f=cmd_init)
    n = sub.add_parser("next"); n.add_argument("dir"); n.set_defaults(f=cmd_next)
    s = sub.add_parser("submit"); s.add_argument("dir"); s.add_argument("cell"); s.add_argument("reply")
    s.add_argument("--tool-uses", type=int, default=None); s.set_defaults(f=cmd_submit)
    r = sub.add_parser("report"); r.add_argument("dirs", nargs="+"); r.add_argument("--out"); r.set_defaults(f=cmd_report)
    c = sub.add_parser("check-tasks"); c.set_defaults(f=cmd_check_tasks)
    a = ap.parse_args()
    a.f(a)


if __name__ == "__main__":
    main()
