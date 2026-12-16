# Experiment results

> These runs were made when the project was called *specguard*; only the name has changed since.

Six small tasks, each scored by hidden tests the model never saw. Two conditions:

- **A:** a pytest file of examples, with pytest output as feedback.
- **B:** pinbehave, with the same examples locked and `pinbehave check --json` as feedback.

Each condition got up to four feedback rounds. In B, weak-property warnings had to be fixed too.

The model was reached through agents told to make exactly one read (the prompt) and one write (the
reply) per round, so they couldn't see the hidden tests. Their tool calls were counted. Extra calls
were mostly attempts to use an unrelated scheduling tool, which were denied, plus one duplicate read
of the agent's own prompt. No agent read any other file. Token counts weren't available in this
setup. Driver: `bench/manual.py`.

## December 2026

| Model | Condition | Runs | Hidden tests passed | Tasks fully correct | Mean rounds |
|---|---|---|---|---|---|
| Opus 5.5 | A | 6 | 49/49 | 6/6 | 1.00 |
| Opus 5.5 | B | 6 | 49/49 | 6/6 | 1.17 |
| Haiku 5.5 | A | 18 | 147/147 | 18/18 | 1.00 |
| Haiku 5.5 | B | 18 | 147/147 | 18/18 | 2.17 |

### What it shows

- **No difference in correctness.** Every solution in both conditions passed every hidden test. Even
  the smaller model gets these tasks right from the intent and three examples, so the experiment
  can't show whether pinbehave prevents bugs. The tasks need to be harder.
- **pinbehave costs rounds.** With Haiku it averaged 2.17 rounds against 1.00. Almost all the extra
  rounds were spent fixing the spec, not the code. Of the 26 findings sent back:
  - 18 were weak-property warnings. Haiku often wrote checks like `f(x) == f(x)`, or properties a
    constant would satisfy, and the audit caught every one.
  - 6 were setup errors: `@requires` too strict for generated inputs (3 cases), or decorators
    missing or commented out (3 cases).
  - 2 were failing checks: a tolerance too tight for large amounts, and one genuine edge case in the
    rate limiter, where a tiny window rounds `now - window` back to `now`. The hidden tests didn't
    cover that edge case.
- **The audit works as designed.** It flagged every weak property set, and the models' fixes
  (coverage checks, boundary properties) were real improvements.

### Changes this suggests

- **Experiment:** harder tasks, where the intent hides traps the examples don't show, so plain tests
  actually miss bugs.
- **Library:** the most common setup failure is `@requires` rejecting too many generated inputs. A
  clearer hint, or deriving input ranges from simple `@requires` bounds, would remove a whole class
  of wasted rounds.

## Calibration with harder tasks (December 2026)

`bench/tasks_hard.py` adds 13 tasks whose intents state rules the visible examples don't exercise:
banker's rounding, SemVer pre-release ordering, daylight-saving time, marginal tax bands, CSV quoting
and others. For each task, a plausible wrong solution passes all visible examples but fails the
hidden tests, so the traps are real.

Haiku, plain condition, 2 runs: **26/26 solutions fully correct.** When a rule is written in the
intent, even the smallest model follows it. Benchmarks of single, clearly specified functions can't
show a benefit from pinbehave, so the focus moved to changing existing code.

## Change requests on existing code (December 2026)

`bench/changes.py`: 6 small modules with visible tests and a change request ("... Nothing else
should change."). Hidden tests score the requested change ("new") and behaviour that must not change
("keep") separately. Each task has a natural shortcut (changing a shared helper, a loose parser,
in-place mutation, ...) that passes the visible tests and the request but breaks a "keep" test.
`python bench/change_bench.py check-tasks` verifies this for every task.

- **A:** the model sees the module, its tests and the request; feedback is pytest output.
- **B:** the same, plus a note that `pinbehave diff` will compare every function before and after on
  hundreds of inputs, a way to declare intended changes (`ACCEPT: module.func - reason`), and the diff
  report as feedback.

Haiku 5.5, 3 runs × 6 tasks per condition, up to 3 rounds:

| Condition | Cells | Requested change done | Nothing else broken | Cells with a regression | Fully correct | Mean rounds |
|---|---|---|---|---|---|---|
| A (tests only) | 18 | 44/45 (98%) | 92/96 (96%) | 3/18 | 14/18 | 1.00 |
| B (tests + pinbehave diff) | 18 | 45/45 (100%) | 96/96 (100%) | 0/18 | 18/18 | 1.06 |

What this does and doesn't show:

- **The direction is right, but the sample is small.** 3/18 regressions against 0/18 gives a
  one-sided Fisher exact p of about 0.11, which isn't significant. More tasks and runs are needed.
- **The A regressions were exactly the planned traps.** Changing the shared rounding helper also
  changed `line_total` and `tax` (once). `median` raising on empty input made `summary([])` crash
  (twice). The fourth A cell that wasn't fully correct missed part of the request (dropping `ß`
  instead of treating it as a separator), rather than breaking something else.
- **The B effect came mostly from the prompt, not the feedback.** 17 of 18 B cells passed the diff
  in round 1. Being told that every function would be compared before and after made the model
  scope its change carefully, for example by guarding `summary` or adding a separate rounding helper.
  The only B retry was a knock-on change: `unique_slug` changed because it calls the accepted
  `slugify`. Telling the agent this check exists is part of using pinbehave (it's what the
  `CLAUDE.md` rules do), but separating the prompt effect from the feedback effect needs an ablation:
  the B prompt with no diff run.
- **The diff would have caught every A regression.** Running `pinbehave diff` on the three regressed
  A cells flags the unrequested function each time (`line_total`, `summary`, `summary`). Detection was
  narrow in the invoice case (1 of 211 inputs, and it missed `tax`), so seeding inputs from tests and
  source constants is essential. Before seeding was added, the diff caught only 2 of the 6 task shortcuts.
- **Library change during the run:** knock-on changes through an accepted function became warnings
  instead of errors before run 3 was scored. That affected one cell (run 3, slug, B), which accepted
  only `slugify` and passed.

Next: the prompt-only ablation, more change tasks (ideally written by someone other than the
library's author), and runs inside a real agent loop where the agent also writes tests.
