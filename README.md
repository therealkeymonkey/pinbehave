# pinbehave

*Formerly specguard.*

**Guardrails for AI-written Python: catch what coding agents break, stop them weakening tests, and
flag changes that make code riskier.**

Coding agents are good at making tests pass. That isn't the same as writing correct code. The bugs
agents actually cause are mostly of two kinds: they change behaviour nobody asked them to change,
and when a test fails they weaken the test. Less often, but worse, they add things nobody asked
for: a network call, a subprocess, an `eval`, or an edit to the CI or hook that was supposed to
check them. pinbehave catches these by comparing your working tree with a git base, with no setup
beyond `git` and type hints:

- **Behaviour diff** (`pinbehave diff`): for every function in a changed file, runs the committed
  version and your edited version on the same generated inputs and reports where they disagree.
  No specs needed.
- **Test-tamper check** (`pinbehave tamper`): flags removed tests, fewer checks (asserts made
  unreachable included), fewer parametrized cases, new skips, `xfail`s and `importorskip`s, `==`
  loosened to `>` and similar, broadened `pytest.raises`, weakened assert helpers, loosened or newly
  added tolerances, asserts that can't fail, and `except`s that swallow failures.
- **Spec changes:** flags a narrowed `@requires`, a removed or changed `@ensures`/`@prop`,
  `examples=False`, a removed `@spec`, and edited locked examples.
- **Capability diff** (`pinbehave guard`): flags functions that can now do something they couldn't
  before: network access, running programs, `eval`/`exec`, unpickling, native code, reading
  environment variables, deleting files.
- **Protected files:** flags changes to the things that keep the checks running: Claude Code
  hooks, CI workflows, pre-commit, pytest and pinbehave config, `CODEOWNERS`, signing keys and the
  agent instructions. You can protect your own paths too, such as auth code.
- **Approvals:** every error fails until the change is fixed or approved. Approvals are recorded
  for review, go stale if the code changes again, and can be required to carry an SSH signature
  from a trusted key, so an agent can't approve its own changes.
- **Specs (optional)** for rules that are easy to get wrong: contracts, human-locked examples, and
  an audit that warns when your properties are so weak a trivial implementation would pass.

`pinbehave guard` runs everything. Reports are compact JSON an agent can act on, and
`pinbehave init` wires it into `CLAUDE.md` and `AGENTS.md`, Claude Code hooks, pytest, pre-commit
and CI.

> **Status:** early prototype (0.1.0). The API may change. Early experiments found that current
> models rarely get a single, clearly specified function wrong, so the focus is now on catching
> regressions and weakened tests. See [bench/RESULTS.md](bench/RESULTS.md).

## Quick start

```bash
pip install git+https://github.com/therealkeymonkey/pinbehave   # Python 3.11+
cd your-project
pinbehave init --claude-code   # agent rules and hooks; add --precommit / --ci if you like
```

After an agent (or you) edits code:

```bash
pinbehave guard          # every check, against the last commit
pinbehave guard --json   # the same, for agents and tools
pinbehave guard --base origin/main   # compare against a branch instead, e.g. in CI
```

Say an agent was asked to make invoices round half-up, and changed a rounding helper shared with
line totals:

```
ERROR app.pricing.line_total [regression] behaviour changed on 17/100 generated inputs
      input: {'price': 2.0, 'qty': -11}
      expected: -22.0
      got: -21.99
      hint: if this change is intended, run `pinbehave approve behavior app.pricing.line_total --reason "..."`
```

That turned up both the unrequested change to `line_total` and a real bug in the new rounding
(negative amounts). If the change is intended:

```bash
pinbehave approve behavior app.pricing.line_total --reason "line totals also round half-up now"
```

This records the change in `.pinbehave/accepted.json`, so it shows up in review. (`pinbehave diff
--accept NAME` does the same.)

If a test was weakened instead:

```
ERROR tests/test_pricing.py::test_total [tamper] tolerance loosened: math.isclose(rel_tol=) 1e-09 -> 0.01
ERROR tests/test_pricing.py::test_refund [tamper] test is now skipped or marked xfail
```

If the change reached for something new, or touched the checks themselves:

```
ERROR app.client:fetch:network [capability] fetch gained a new capability: network, can send data
      off the machine (requests.post)
ERROR .github/workflows/ci.yml [protected] protected file changed: CI, which runs pinbehave and holds secrets
```

Approving tests, capabilities and protected files needs a human at a terminal (see
[Approvals](#approvals)).

### How the behaviour diff works

- **Which files:** Python files changed since the base (default `HEAD`; uncommitted edits
  included), plus unchanged modules that import one of them, since a changed helper can change
  its callers. Test files are left to the tamper check. Deleted and renamed modules are reported,
  and renamed modules are still compared against their old name.
- **Which functions:** public, top-level functions in those files, including generators (their
  first 1,000 items are compared). New functions are skipped, since there's nothing to regress.
  Async functions are listed as not compared for now. Removed functions and changed signatures,
  including changed default values or parameter kinds, are reported as warnings. When the only
  signature change is new optional parameters, the old parameters are still compared, with the new
  ones left at their defaults.
- **Inputs:** generated from type hints, or from a function's `@spec` strategies if it has one. If
  the hints were removed, the base version's hints are used. Inputs are seeded with the literal
  arguments your tests pass to the function and the constants in both versions of the module and
  the project modules it imports, then mutated (floats include NaN and infinity), so narrow changes
  (one prefix, one threshold) are still hit. Functions with no hints in either version are reported
  as not compared.
- **Running both versions:** each version runs in its own subprocess, the base version from a
  clean export of the base commit. The subprocess gets a minimal environment, so secrets in your
  shell never reach the code. Writes, renames, links and deletes outside a temp folder,
  subprocesses and network calls are blocked. Functions that try them, or that return different
  results on repeat calls, are reported as not compared. If the current version attempts a side
  effect the base version never did, that's reported as a new capability. Results come back as
  plain JSON, never pickles.
- **Comparing:** floats compare with a small tolerance, and `0` equals `0.0`. Changes to the
  arguments in place (an edited list or dict) count as a behaviour change. A call that hangs (over 2
  seconds) stops that function's run, and hanging where the base didn't counts as a change. The
  report shows the simplest input that differs.
- **Fails closed:** if the base commit can't be found, or the base version won't import, nothing
  was compared, so the guard reports an error rather than passing. (A project with no commits yet,
  or not in git at all, passes with a warning.)

## Risky changes

### Capability diff

For every Python file changed since the base (new and untracked files included), pinbehave lists
what each function can do and compares it with the base version. It resolves import aliases
(`import subprocess as sp`), `from` imports (relative ones too), simple reassignments
(`run = eval`) and `getattr(os, "system")`. Capabilities also flow through calls: a function
that newly calls a helper in the same module, or a function imported from another module in the
project, that can open network connections is reported, with "via helper()" in the finding. Those
are warnings: the risky code itself was already reviewed, and if it changed it gets its own
finding. A direct new use is an error.

| Capability | Examples | Level in code | Level in tests |
|---|---|---|---|
| network | `socket`, `requests`, `httpx`, `urllib.request`, `boto3` | error | error |
| process | `subprocess`, `os.system`, `os.exec*`, `pty`, `multiprocessing` | error | warning |
| dynamic code | `eval`, `exec`, `compile`, `__import__`, `importlib.import_module`, including `eval` passed as a value | error | error |
| unsafe deserialization | `pickle`, `marshal`, `shelve`, `yaml.load` without `SafeLoader`/`BaseLoader`, `torch.load` without `weights_only=True` | error | error |
| native code | `ctypes`, `cffi` | error | error |
| environment | `os.environ`, `os.getenv` | warning | warning |
| file deletion | `os.remove`, `shutil.rmtree`, `Path.unlink` | warning | warning |

A function that already had a capability in the base version isn't reported again. Tests and
`conftest.py` are scanned too, since they run on every developer's machine and in CI next to its
secrets. Approve a needed capability with `pinbehave approve capability MODULE:FUNCTION:CATEGORY`,
using the name from the finding.

### Protected files

These fail the guard when changed, unless approved:

- `.claude/settings.json` and `.claude/hooks/`
- `.pre-commit-config.yaml`, `.github/workflows/`, `.gitlab-ci.yml`
- `CODEOWNERS` (root, `.github/` or `docs/`)
- `.pinbehave/allowed_signers`
- `pytest.ini`; the `[tool.pinbehave]`, `[tool.pytest...]` and `pytest11` entry-point tables in
  `pyproject.toml`; and the pytest, pinbehave and entry-point sections of `setup.cfg`
- the locked examples folder (`specs/locked/` by default). `pinbehave lock` records its own approval
- in any `conftest.py`: `pytest_*` hooks (defined or assigned), `pytest_plugins`, and autouse
  fixtures, since they can deselect, skip or rewrite tests without touching a test file
- the pinbehave block in `AGENTS.md` and `CLAUDE.md` (the rest of those files is yours)
- pinbehave's own code, when the copy running the checks lives inside the repository (vendored or
  installed in editable mode). Set `protect_self = false` in `[tool.pinbehave]` to turn this off.
  It's off automatically in pinbehave's own repository.

Other changes to `conftest.py`, and changes to `tox.ini` and `noxfile.py`, are warnings. Add your
own paths in `pyproject.toml`:

```toml
[tool.pinbehave]
protected = ["src/app/auth/**", "deploy/**"]
```

The protected list is read from the base commit, so a change can't unprotect itself. The Claude
Code pre-edit hook blocks agent edits to protected paths, `.pinbehave/` and the pinbehave block of
`AGENTS.md`/`CLAUDE.md` before they happen.

### Spec changes

Every part of a spec can be loosened with one edit, so `guard` compares each function's spec
decorators with the base commit. These are errors until approved with
`pinbehave approve spec module.function --reason "..."`:

- `@requires` added, removed or changed. It decides which inputs are checked, including the
  behaviour diff's, so narrowing it can hide a bug at exactly the excluded values.
- an `@ensures` or `@prop` removed or changed
- `@spec` removed, or its arguments changed (such as `examples=False`)

Adding an `@ensures` or `@prop`, or rewording the intent, is fine.

## Approvals

Every error fails the guard until the change is fixed or approved. Warnings are printed but only
fail with `--strict`.

```bash
pinbehave approve behavior app.pricing.total --reason "invoices round half-up (#41)"
pinbehave approve test tests/test_pricing.py::test_total --reason "spec changed in #42"
pinbehave approve capability app.client:fetch:network --reason "calls the billing API (#57)"
pinbehave approve file .github/workflows/ci.yml --reason "add Python 3.13"
pinbehave approve spec app.pricing.total --reason "discount rule changed in #63"
pinbehave approvals      # list approvals and whether each one is trusted
```

- Approvals are stored in `.pinbehave/accepted.json`, so they show up in code review.
- An approval covers one kind of finding: approving a behaviour change never silences a
  capability or protected-file finding with the same name.
- Each approval applies to one base commit and records a fingerprint of the whole file it
  approved. If the file changes again, including helpers, constants, fixtures or markers outside
  the approved function, the approval goes stale and the finding comes back.
- Agents may declare intended behaviour changes themselves (that's how they tell a reviewer what
  they meant to change). Approving tests, capabilities, protected files and spec changes needs an
  interactive terminal. That's only a speed bump: an agent running in a real terminal passes it. Signed
  approvals are the real control, and until you set them up the guard warns whenever it relies on
  an unsigned approval for a test, capability or protected file.

### Signed approvals

Anyone who can write files, an agent included, can write `accepted.json`. To make approvals
trustworthy, require signatures. (pinbehave refuses to write approvals through a symlinked
`.pinbehave/` folder or lock file, so a cloned repository can't redirect the write.)

```bash
pinbehave signers add ~/.ssh/id_ed25519.pub     # identity defaults to your git email
git checkout -b trust-keys && git add .pinbehave/allowed_signers   # merge through a reviewed PR
```

Once `.pinbehave/allowed_signers` is in the base commit (even with no keys in it yet):

- every approval must carry an SSH signature (`ssh-keygen -Y sign`, OpenSSH 8.2+) from a listed
  key, and approving always needs a terminal. The one exception: while the committed list has no keys yet, adding the first key can be
  approved unsigned, so setup can go through a reviewed pull request (the guard warns about it)
- the key comes from `--key`, `PINBEHAVE_SIGNING_KEY`, or git's `user.signingkey` when
  `gpg.format=ssh`
- the signer list is read from the base commit, never the working tree, so adding your own key in
  a change doesn't make it trusted
- unsigned, tampered or stale approvals are ignored and listed as warnings, so the original
  finding stands

Give the signing key a passphrase or use a hardware key (`ed25519-sk`). An agent running as you
can otherwise use an unprotected key or a loaded `ssh-agent`.

## Specs (optional)

For functions whose rules are easy to get wrong (money, time, parsing, business rules), write a
spec:

```python
import math
from pinbehave import spec, requires, ensures, prop

@spec("PRICE-001",
      intent="Order total: qty x price. 10% off over 100 units, 15% off over 500.",
      boundaries={"qty": [100, 500]})        # always tries 99/100/101 and 499/500/501
@requires(lambda qty, price: qty >= 0 and price >= 0)
@ensures(lambda result, qty, price: 0 <= result <= qty * price + 1e-9)
@ensures(lambda result, qty, price: qty > 100 or math.isclose(result, qty * price),
         desc="no discount at or below 100 units")
@prop(lambda f, qty, price: math.isclose(f(qty, 2 * price), 2 * f(qty, price)),
      desc="total scales linearly with price")
def total(qty: int, price: float) -> float:
    ...
```

Add a few examples as a draft in `specs/locked/PRICE-001.json`. You can write them yourself, or let
the agent propose them:

```json
{"spec": "PRICE-001",
 "cases": [{"args": [100, 2.0], "expected": 200.0, "note": "no discount at exactly 100"},
           {"args": [101, 2.0], "expected": 181.8}],
 "approved_by": null, "approved_at": null, "sha256": null}
```

Review and approve them. Only a person at a terminal can do this:

```bash
pinbehave lock PRICE-001
```

`pinbehave check` (included in `guard`) then checks every spec.

If someone writes `qty >= 100` where the spec says "over 100", the check reports it like this:

```json
{"level": "error", "spec": "PRICE-001", "check": "ensures",
 "message": "@ensures failed: no discount at or below 100 units",
 "input": {"qty": 100, "price": 1.0}, "got": 90.0, "shrunk": true, "location": "pricing.py:10"}
```

### How spec checks work

`pinbehave check` runs three independent checks on every spec:

| Check | What it does | Catches |
|---|---|---|
| **Fuzz** | Generates inputs with [Hypothesis](https://hypothesis.works) from type hints, with boundary values mixed in, then tests every `@ensures` and `@prop` and shrinks any failure to the smallest input | Logic errors, off-by-one boundaries, unexpected exceptions |
| **Examples** | Runs the locked cases and verifies their hash | Misread requirements, and agents editing tests to make them pass |
| **Audit** | Runs trivial stand-in implementations against your properties | Specs too weak to catch anything |

- **Exit codes** (all commands): `0` no errors (warnings are printed but don't fail), `1` errors. With `--strict`,
  warnings fail too. `2` means a usage problem, such as `lock` run without a terminal.
- **Finding no specs at all is an error in `check`,** so a misconfigured project can't pass by
  checking nothing. `guard` runs on projects without specs too, so there it relies on the spec-change
  check instead: removing specs that the base commit had is an error.

### Writing specs

- **`@requires(pred)`**: which inputs are valid. Invalid inputs are skipped when fuzzing.
- **`@ensures(pred)`**: a predicate over `result` and the inputs.
- **`@prop(pred)`**: a relational property. It receives `f`, the implementation itself, so the
  audit can run the same property against stand-ins.
- Predicates receive arguments by parameter name. `desc=` gives a predicate a readable name in
  reports.
- `pinbehave.props` has ready-made properties: `idempotent`, `ordered`, `is_permutation`,
  `preserves_length`, `output_in_input`, `subset_of_input`, `involution`. Each one alone is
  satisfied by some trivial implementation, and the audit will tell you which.

`@spec` options:

| Option | Purpose |
|---|---|
| `boundaries={"qty": [100]}` | Always try these values and their neighbours |
| `strategies={"n": st.integers(1, 100)}` | Override the inputs inferred from type hints |
| `raises=(ValueError,)` | Exceptions the function may raise for valid inputs |
| `allow_degenerate=["identity"]` | Silence the audit for a stand-in that is genuinely correct |
| `examples=False` | Don't require a locked examples file |

Contracts are also checked on every call when `PINBEHAVE_RUNTIME=1` is set, and during pytest runs
in projects that use pinbehave. Otherwise the decorator calls straight through.

### Locked examples

Anyone, including an agent, can write a **draft** with `"sha256": null`. `pinbehave lock <ID>`:

1. shows each case next to what the current code returns
2. refuses to run without an interactive terminal
3. asks you to type the spec ID
4. records who approved it and a hash of the cases

If a case or the approver changes afterwards, the check fails. Drafts and missing files fail too.

## Using it with coding agents

`pinbehave init` sets up a project for agents:

- **Rules:** a short block in `CLAUDE.md` and `AGENTS.md` (read by Claude Code, Cursor, Copilot,
  Codex and others). It covers running `pinbehave guard`, declaring intended behaviour changes,
  never weakening tests, and, for specs, writing independent checks and never touching approved
  examples.
- **Claude Code hooks** (`--claude-code`):
  - edits to `specs/locked/`, `.pinbehave/`, protected files and the pinbehave block of
    `AGENTS.md`/`CLAUDE.md` are blocked
  - shell commands that approve, lock or sign, fake a terminal, skip pre-commit (`--no-verify`) or
    write to protected paths are blocked. This is string matching, so it stops accidents and easy
    shortcuts, not a determined agent; pre-commit and CI are the backstop
  - after each edit to a `.py` file or a protected file, `pinbehave guard` runs and any problems go
    straight back to the agent. The behaviour diff gets 45 seconds per module here, inside the hook's
    120-second limit
- **pytest plugin:** turns itself on in any project with `[tool.pinbehave]`. Each spec becomes a
  test, and contracts are checked during your normal tests. Turn it off with `--no-pinbehave`.
- **pre-commit** (`--precommit`) and **GitHub Actions** (`--ci`) run `pinbehave guard` and are the
  backstop for every agent and every person. The CI workflow compares a pull request with its base
  branch (and a push with the previous commit, or the default branch for a new branch), and installs
  pinbehave at a pinned release tag from outside the repository, so a pull request can't change the
  checker.
- **Code owners:** make `specs/locked/` and `.pinbehave/` owner-reviewed, since that's where
  locked examples, approvals and trusted keys live. Signed approvals protect `accepted.json`;
  code owners protect `allowed_signers` itself.
- **JSON reports** include a `counts` object (`functions_compared`, `test_files_compared`,
  `files_checked`, `modules_scanned`, `spec_modules_checked`, `specs`), so a tool can tell a clean
  report from one that checked nothing.

`init` never overwrites your content. It edits marked blocks and merges settings, and running it
again changes nothing.

## Why it's designed this way

pinbehave grew out of a question: if AI writes the code, what should the language around it look
like? Building a new language was more work than it was worth, but several ideas survived scrutiny,
and each is a feature here:

- **Specs pay off because they can be audited, not because they're reliable.** A model writes
  confident, wrong contracts as easily as wrong code. The value is that a three-line contract is
  something a person can check and a 200-line implementation often isn't.
- **A check that shares the generator's context shares its blind spots.** Tests the agent writes
  for its own code agree with its misunderstanding. Hence examples that only a human can lock, and
  the rule against reusing the function's helpers inside checks.
- **Relational properties are useful but easy to game.** "Sorting twice equals sorting once" is
  satisfied by doing nothing. So pinbehave tests your properties against trivial implementations
  instead of trusting them.
- **One source for definition, several for validation.** The spec defines the behaviour. The
  fuzzer, the human-approved examples and the audit are separate checks against it.
- **Protect what exists before specifying what's new.** Current models rarely get a single,
  clearly specified function wrong, but they often change behaviour nobody asked about, and they
  weaken tests that get in their way. Both can be checked against the last commit with no specs
  at all.
- **Intent can't be verified by machine.** The best you can do is shrink what a person must
  personally vouch for, from thousands of lines of code down to a short spec and a few examples.

## Limits

- The behaviour diff compares public top-level functions only (not methods or async functions),
  and only functions with type hints (in either version) or a `@spec`. Bugs in new functions aren't
  compared, since there's no old version. Inputs follow the type hints, so values the hints rule
  out (like `null` in a `dict[str, int]`) aren't tried. Generated inputs can miss a change that only
  shows up on rare inputs. Treat a clean diff as evidence, not proof.
- Side-effect blocking in the diff is a safety net against accidents, not a security sandbox. Run
  untrusted code in a container.
- The capability diff reads the code, so a determined attacker can hide a capability (for example
  by building names from strings). The runtime check in the diff catches some of these, even when
  the code catches the sandbox's error, but only for existing functions it can run. Calls into
  other project modules are followed two levels deep, and an approval doesn't go stale when
  only a module the approved code imports changes. Treat it as a tripwire for unexpected changes, not proof that code is
  safe. Your real protection is that approvals need a human and CI runs where the agent can't
  change it.
- Protected-file and capability findings apply to people's changes too: a human pull request that
  edits CI needs `pinbehave approve file ...` like an agent's would.
- The tamper check works structurally on test functions and the helpers in the same file. It
  can't tell whether a changed expected value is right, so those are warnings for a human, not
  errors (an agent changing an expected value to match buggy output still shows up in the
  behaviour diff). A tolerance passed through a variable can't be compared either.
- The hooks are Claude Code's. A shell command can still change a locked or protected file in ways
  the Bash hook doesn't recognise, though the guard then fails in pre-commit and CI. Committing
  with `--no-verify` and then running the guard against `HEAD` compares nothing; CI compares with
  the base branch, which is why it's the backstop.
- `pinbehave lock` refusing to run without a terminal is a speed bump, not real security. Review
  changes to `specs/locked/` like code.
- Fuzzing finds bugs; it doesn't prove their absence.
- Fit varies by kind of code:
  - **Best:** pure logic such as calculations, parsers, transforms, validation and business rules.
  - **Partial:** I/O-heavy code, which you check at mocked boundaries.
  - **Poor:** UI, concurrency and non-deterministic code.

## The experiment

`bench/change_bench.py` is the main experiment: change requests on existing modules, scored by
hidden tests for both the requested change and the behaviour that must stay the same. Plain tests
are compared against tests plus `pinbehave diff`. Early results (Haiku, 18 cells per condition):
3/18 vs 0/18 cells with a regression, a promising direction but not yet significant. Details and
caveats are in [bench/RESULTS.md](bench/RESULTS.md).

```bash
python bench/change_bench.py check-tasks       # validate the tasks (no model)
```

`bench/run.py` is the original experiment: new functions written from scratch, scored by hidden
tests the model never sees:

- **A:** plain pytest examples.
- **B:** pinbehave, with the same examples locked and its JSON reports as feedback.

```bash
python bench/run.py --check-references           # sanity-check the tasks
pip install anthropic && ANTHROPIC_API_KEY=... python bench/run.py --runs 3 --rounds 4
```

Both scripts run code written by the model on your machine, so use a container or a throwaway VM.
I wrote every benchmark task, there's no held-out set, and the input seeding was added after the
diff missed traps in the first run (see RESULTS.md). The results show direction, not how much this
helps in real use; independent tasks would be the real test.
First results are in [bench/RESULTS.md](bench/RESULTS.md). If you run it, please open an issue with
your results table.

## Roadmap

Ideas not built yet, in rough priority order (to be re-sorted by experiment results):

- **Safety-weakening detector:** flag `verify=False`, `shell=True`, removed auth decorators,
  wider CORS rules and swallowed errors in security code.
- **Dependency diff:** flag new packages that don't exist on PyPI, names one edit away from
  popular packages, unpinned versions and `git+` URLs.
- **Hallucinated-API guard:** flag calls to functions that don't exist in the installed packages.
- **Hidden-code detection:** encoded blobs passed to `exec`, names built from strings, Unicode
  direction tricks.
- **Sandboxed test runs:** run the test suite in CI with network and outside-writes blocked.
- **Scope check:** the agent declares which files it will touch, and edits elsewhere are flagged.
- **Destructive operations:** `DROP TABLE` in migrations, `rm -rf` on non-temporary paths,
  force-pushes in scripts.
- **Methods and classes** in the behaviour diff, and async functions.
- **Context cards:** a compact interface summary of a module, for the agent's context.
- **Mutation-based spec strength:** measure how many deliberate bugs the spec catches.
- **Reference oracles:** compare a fast implementation against a slow, obviously correct one.
- **An MCP server.**

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). The most useful contributions right now are experiment
results, reports of false alarms, and new stand-ins for the audit.

```bash
git clone https://github.com/therealkeymonkey/pinbehave && cd pinbehave
pip install -e '.[dev]' && pytest
```

## License

MIT
