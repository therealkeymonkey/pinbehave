"""A/B experiment: does pinbehave help an LLM produce correct code?

Condition A: the model sees the intent and a pytest file of examples; feedback is pytest output.
Condition B: the model sees the intent, the pinbehave agent instructions and the same examples as
             approved locked examples; feedback is `pinbehave check --json`.
Both get the same number of repair rounds. Afterwards a hidden test suite scores the final code.

WARNING: this runs code written by a model on your machine, with your user's access. Run it in a
container or a throwaway VM.

    python bench/run.py --check-references          # sanity-check tasks (no model)
    python bench/run.py --fake                      # exercise the plumbing (no model)
    ANTHROPIC_API_KEY=... python bench/run.py --model claude-sonnet-5-5 --runs 3 --rounds 4
"""

from __future__ import annotations

import argparse
import inspect
import json
import os
import re
import statistics
import subprocess
import sys
import tempfile
import textwrap
import time
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).parent))
import importlib  # noqa: E402

TASKSETS = {"basic": "tasks", "hard": "tasks_hard"}


def load_taskset(name: str) -> tuple[list[dict[str, Any]], str]:
    mod = importlib.import_module(TASKSETS[name])
    return mod.TASKS, mod.HIDDEN_PRELUDE


TASKS, HIDDEN_PRELUDE = load_taskset("basic")

from pinbehave import lockfile  # noqa: E402
from pinbehave.examples import run_cases, same  # noqa: E402

INSTRUCTIONS = ((Path(__file__).parents[1] / "src/pinbehave/templates/agent_instructions.md").read_text()
                .replace("$locked_dir", "specs/locked"))
SYSTEM = ("You write a single Python module named impl.py. Reply with the complete file in one "
          "```python code block. Do not include tests in it.")


# ------------------------------------------------------------ workdir + feedback

def _examples_test_file(task: dict[str, Any]) -> str:
    lines = ["import pytest", "import impl", "from _helpers import same", ""]
    for i, c in enumerate(task["examples"]):
        args = ", ".join(repr(a) for a in c["args"])
        if "raises" in c:
            lines += [f"def test_example_{i}():", f"    with pytest.raises({c['raises']}):",
                      f"        impl.{task['func']}({args})", ""]
        else:
            lines += [f"def test_example_{i}():", f"    assert same({c['expected']!r}, impl.{task['func']}({args}))",
                      ""]
    return "\n".join(lines)


def setup_workdir(task: dict[str, Any], condition: str, root: Path) -> Path:
    wd = root / f"{task['id']}_{condition}"
    wd.mkdir(parents=True)
    if condition == "A":
        (wd / "_helpers.py").write_text("import math\nfrom typing import Any\n\n" + inspect.getsource(same))
        (wd / "test_examples.py").write_text(_examples_test_file(task))
    else:
        (wd / "pyproject.toml").write_text('[tool.pinbehave]\nmodules = ["impl"]\nlocked_dir = "specs/locked"\n')
        path = lockfile.write_draft(wd / "specs/locked", task["spec_id"], task["examples"])
        lockfile.approve(lockfile.load(path), "bench-human")
    return wd


def _run(cmd: list[str], wd: Path, timeout: int = 300) -> subprocess.CompletedProcess[str]:
    """Run a check. A timeout counts as a failed check instead of aborting the experiment."""
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    try:
        return subprocess.run(cmd, cwd=wd, capture_output=True, text=True, timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        # A result object only; nothing is executed here.
        return subprocess.CompletedProcess(args="timeout", returncode=124, stdout="",
                                           stderr=f"timed out after {timeout}s (infinite loop or very slow code?)")


def feedback(task: dict[str, Any], condition: str, wd: Path) -> tuple[bool, str, dict[str, Any]]:
    if condition == "A":
        r = _run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--no-pinbehave",
                  "test_examples.py"], wd)
        out = "\n".join((r.stdout + r.stderr).strip().splitlines()[-60:])
        return r.returncode == 0, out, {}
    r = _run([sys.executable, "-m", "pinbehave.cli", "check", "--json", "--spec", task["spec_id"]], wd)
    try:
        rep = json.loads(r.stdout)
    except json.JSONDecodeError:
        return False, (r.stdout + r.stderr)[-4000:], {"crash": True}
    degenerate = sum(1 for f in rep["findings"] if f["check"] == "degenerate")
    # B counts warnings as unfinished too: the rules tell the model to fix weak properties
    return rep["errors"] == 0 and rep["warnings"] == 0, r.stdout, {"degenerate": degenerate, "errors": rep["errors"],
                                         "warnings": rep["warnings"]}


def hidden_score(task: dict[str, Any], wd: Path) -> tuple[int, int]:
    prelude = task.get("_prelude", HIDDEN_PRELUDE)
    (wd / "hidden_test.py").write_text(prelude + textwrap.dedent(task["hidden"]))
    _run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--no-pinbehave",
          "hidden_test.py", "--junitxml=hidden.xml"], wd)
    try:
        suite = ET.parse(wd / "hidden.xml").getroot()
        suite = suite if suite.tag == "testsuite" else suite[0]
        total = int(suite.get("tests", 0))
        bad = int(suite.get("failures", 0)) + int(suite.get("errors", 0))
        if total == 0:  # collection error (e.g. impl.py doesn't import)
            return 0, len(re.findall(r"^def test_", task["hidden"], re.M))
        return total - bad, total
    finally:
        (wd / "hidden_test.py").unlink(missing_ok=True)


# ------------------------------------------------------------ prompts + models

def first_prompt(task: dict[str, Any], condition: str, wd: Path) -> str:
    head = (f"Write impl.py containing:\n\n    {task['signature']}\n\n"
            f"What it must do: {task['intent']}\n\n")
    if condition == "A":
        return head + "These tests must pass (test_examples.py):\n\n```python\n" + \
            (wd / "test_examples.py").read_text() + "\n```"
    examples = (wd / "specs/locked" / f"{task['spec_id']}.json").read_text()
    return (head + f"Use spec id {task['spec_id']} and the intent above. Project rules:\n\n{INSTRUCTIONS}\n\n"
            f"The examples are already approved (specs/locked/{task['spec_id']}.json):\n\n```json\n{examples}```\n"
            "After you reply, `pinbehave check --json` is run and its report sent back to you.")


def retry_prompt(condition: str, out: str) -> str:
    what = "Running the tests gave" if condition == "A" else "`pinbehave check --json` reported"
    return f"{what}:\n\n```\n{out}\n```\n\nReply with the complete corrected impl.py."


def extract_code(text: str) -> str:
    blocks = re.findall(r"```(?:python|py)?\n(.*?)```", text, re.S)
    return blocks[-1] if blocks else text


@dataclass
class Reply:
    text: str
    tokens: int


class AnthropicClient:
    def __init__(self, model: str):
        import anthropic  # pip install anthropic
        self.client = anthropic.Anthropic()
        self.model = model

    def __call__(self, messages: list[dict[str, str]], task: dict[str, Any], condition: str) -> Reply:
        for attempt in range(5):
            try:
                r = self.client.messages.create(model=self.model, max_tokens=4000, system=SYSTEM,
                                                messages=messages)
                text = "".join(b.text for b in r.content if getattr(b, "type", "") == "text")
                return Reply(text, r.usage.input_tokens + r.usage.output_tokens)
            except Exception:
                if attempt == 4:
                    raise
                time.sleep(2 ** attempt * 5)
        raise RuntimeError("unreachable")


class FakeClient:
    """Plumbing test: returns the reference solution (decorated minimally in condition B)."""

    def __call__(self, messages: list[dict[str, str]], task: dict[str, Any], condition: str) -> Reply:
        code = task["reference"]
        if condition == "B":
            code = ("from pinbehave import spec\n" + code).replace(
                "\ndef ", f"\n@spec({task['spec_id']!r}, intent={task['intent']!r})\ndef ", 1)
        return Reply(f"```python\n{code}\n```", 0)


# ------------------------------------------------------------ loop + results

@dataclass
class Result:
    task: str
    condition: str
    run: int
    rounds: int = 0
    feedback_passed: bool = False
    hidden_passed: int = 0
    hidden_total: int = 0
    tokens: int = 0
    degenerate_warnings_seen: int = 0
    error: str | None = None
    transcript: list[dict[str, str]] = field(default_factory=list)

    @property
    def fully_correct(self) -> bool:
        return self.hidden_total > 0 and self.hidden_passed == self.hidden_total


def run_one(task: dict[str, Any], condition: str, run: int, client: Any, rounds: int, root: Path) -> Result:
    res = Result(task["id"], condition, run)
    wd = setup_workdir(task, condition, root / f"run{run}")
    messages = [{"role": "user", "content": first_prompt(task, condition, wd)}]
    try:
        for i in range(rounds):
            reply = client(messages, task, condition)
            res.tokens += reply.tokens
            res.rounds = i + 1
            messages.append({"role": "assistant", "content": reply.text})
            (wd / "impl.py").write_text(extract_code(reply.text))
            ok, out, extra = feedback(task, condition, wd)
            res.degenerate_warnings_seen += extra.get("degenerate", 0)
            if ok:
                res.feedback_passed = True
                break
            messages.append({"role": "user", "content": retry_prompt(condition, out)})
    except Exception as e:
        res.error = f"{type(e).__name__}: {e}"
    res.hidden_passed, res.hidden_total = hidden_score(task, wd)
    res.transcript = messages
    return res


def summarise(results: list[Result]) -> str:
    rows = ["| Condition | Runs | Hidden tests passed | Fully correct | Mean rounds | Mean tokens | "
            "Degenerate warnings |", "|---|---|---|---|---|---|---|"]
    for cond in sorted({r.condition for r in results}):
        rs = [r for r in results if r.condition == cond]
        passed = sum(r.hidden_passed for r in rs)
        total = sum(r.hidden_total for r in rs)
        rows.append(f"| {cond} | {len(rs)} | {passed}/{total} ({passed / max(total, 1):.0%}) | "
                    f"{sum(r.fully_correct for r in rs)}/{len(rs)} | "
                    f"{statistics.mean(r.rounds for r in rs):.2f} | {statistics.mean(r.tokens for r in rs):,.0f} | "
                    f"{sum(r.degenerate_warnings_seen for r in rs)} |")
    rows += ["", "| Task | Condition | Run | Rounds | Hidden | Feedback passed | Error |", "|---|---|---|---|---|---|---|"]
    for r in sorted(results, key=lambda r: (r.task, r.condition, r.run)):
        rows.append(f"| {r.task} | {r.condition} | {r.run} | {r.rounds} | {r.hidden_passed}/{r.hidden_total} | "
                    f"{'yes' if r.feedback_passed else 'no'} | {r.error or ''} |")
    return "\n".join(rows)


def check_references(tasks: list[dict[str, Any]]) -> int:
    bad = 0
    with tempfile.TemporaryDirectory() as tmp:
        for task in tasks:
            wd = Path(tmp) / task["id"]
            wd.mkdir()
            (wd / "impl.py").write_text(task["reference"])
            p, t = hidden_score(task, wd)
            ns: dict[str, Any] = {}
            exec(task["reference"], ns)
            ex = run_cases(ns[task["func"]], task["examples"])
            ex_ok = sum(r.passed for r in ex)
            print(f"{task['id']:14} hidden {p}/{t}  examples {ex_ok}/{len(ex)}")
            bad += p != t or ex_ok != len(ex)
    return 1 if bad else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", default="claude-sonnet-5-5")
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--rounds", type=int, default=4)
    ap.add_argument("--tasks", nargs="*", help="task ids (default: all)")
    ap.add_argument("--conditions", nargs="*", default=["A", "B"])
    ap.add_argument("--fake", action="store_true", help="no model: return reference solutions")
    ap.add_argument("--check-references", action="store_true")
    ap.add_argument("--taskset", choices=sorted(TASKSETS), default="basic")
    ap.add_argument("--out", default=str(Path(__file__).parent / "results"))
    args = ap.parse_args()

    all_tasks, prelude = load_taskset(args.taskset)
    for t in all_tasks:
        t["_prelude"] = prelude
    if args.check_references:
        return check_references(all_tasks)

    client = FakeClient() if args.fake else AnthropicClient(args.model)
    tasks = [t for t in all_tasks if not args.tasks or t["id"] in args.tasks]
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    results: list[Result] = []
    with tempfile.TemporaryDirectory() as tmp:
        for run in range(1, args.runs + 1):
            for task in tasks:
                for cond in args.conditions:
                    r = run_one(task, cond, run, client, args.rounds, Path(tmp))
                    print(f"run {run} {task['id']:13} {cond}: rounds={r.rounds} "
                          f"hidden={r.hidden_passed}/{r.hidden_total} {r.error or ''}", flush=True)
                    results.append(r)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    (out / f"results-{stamp}.json").write_text(json.dumps(
        {"model": None if args.fake else args.model, "rounds": args.rounds,
         "results": [asdict(r) for r in results]}, indent=2))
    table = summarise(results)
    (out / f"results-{stamp}.md").write_text(table + "\n")
    print("\n" + table)
    return 0


if __name__ == "__main__":
    sys.exit(main())
