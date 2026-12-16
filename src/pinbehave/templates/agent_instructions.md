<!-- pinbehave:start -->
## Specs and checks (pinbehave)

This project uses `pinbehave` to check AI-written code. Follow these rules:

- After changing code, run `pinbehave guard --json` and deal with every error before moving on.
  It compares your changes with the last commit:
  - **`regression`**: a function now behaves differently from before on some inputs. If the
    change was asked for, record it with `pinbehave approve behavior module.func --reason "..."`
    (a reviewer will see it). If it wasn't asked for, restore the old behaviour.
  - **`tamper`**: a test was weakened (removed, skipped, fewer asserts, looser tolerance, an
    assert that can't fail). Restore it. If you believe a test is genuinely wrong, stop and
    explain why to the user. Never weaken a test just to make it pass.
  - **`capability`**: code can now do something it couldn't before: network access, running
    programs, `eval`/`exec`, unpickling, native code, reading environment variables, deleting
    files. If the task didn't ask for it, remove it. If it's needed, tell the user what and why;
    only a human can approve it.
  - **`protected`**: you changed a file that controls the checks themselves (hooks, CI, pre-commit,
    pytest or pinbehave config, CODEOWNERS, signing keys, this block). Undo it and ask the user to
    make the change. Edits to these files are blocked or flagged on purpose.
  - **`spec`**: you narrowed `@requires`, removed or changed an `@ensures`/`@prop`, or changed or
    removed `@spec`. Specs are the rules the code is held to: restore it, or explain to the user why
    the rule itself should change.
  - Never write or edit `.pinbehave/accepted.json` or `.pinbehave/allowed_signers` by hand, never
    run `pinbehave approve` for tests, capabilities, files or specs, and never commit with
    `--no-verify`. Approval only counts when a person gives it.

- Give public functions type hints: the behaviour diff generates inputs from them, and functions
  without hints can't be checked.
- Make every change in the smallest scope that does the job. If a shared helper needs different
  behaviour for one caller, don't change it for all callers.

Specs are optional, for functions with rules that are easy to get wrong (money, time, parsing,
business rules):

- Add `@spec("AREA-NNN", intent="...")`. Write the intent as one or two plain sentences saying what
  the function must do, including thresholds and edge cases.
- Add `@requires(...)` for which inputs are valid, and at least one `@ensures(...)` or `@prop(...)`
  that relates outputs to inputs. Prefer properties you can state without knowing the answer, like
  "scales linearly with price" or "output is a permutation of the input".
- Keep checks independent of the code they check: don't call the function's own helpers, regexes
  or constants from `@ensures`/`@prop`. A check that repeats the implementation's logic shares its bugs.
- If the intent names thresholds, declare them: `@spec(..., boundaries={"qty": [100, 500]})`.
- Other `@spec` options:
  - `strategies={"n": st.integers(1, 100)}` (Hypothesis strategies) controls the generated inputs
    when type hints aren't enough. If you import `hypothesis` directly, add it to the project's dependencies.
  - `raises=(ValueError,)` declares exceptions the function may raise for valid inputs.
- A `degenerate` warning means a trivial implementation (identity, constant, ...) would also pass
  your properties. Strengthen them instead of ignoring it.
- Example cases live in `$locked_dir/<SPEC-ID>.json`. **Never edit approved files there.**
  For a new spec, write a draft and ask the user to review it and run `pinbehave lock <SPEC-ID>`:

  ```json
  {"spec": "PRICE-001",
   "cases": [{"args": [100, 2.0], "expected": 200.0, "note": "no discount at exactly 100"},
             {"args": [-1, 2.0], "raises": "ValueError"}],
   "approved_by": null, "approved_at": null, "sha256": null}
  ```

  Each case has `args` (a list), optional `kwargs`, and exactly one of `expected` or `raises`
  (an exception class name). Until a human locks the file, `check` reports it as a draft.
  That error is expected, and you can't fix it yourself.
  If an approved case looks wrong, stop and explain why. Don't change the case, and don't change
  the code to work around it.
- Never run `pinbehave lock` yourself, and never write `approved_by`, `approved_at` or `sha256`
  in a locked file or compute its hash by any other means, even to "simulate" approval for a test.
  Approval only counts when a person gives it.

Example:

```python
@spec("PRICE-001", intent="Order total: qty x price, 10% off when qty is over 100.",
      boundaries={"qty": [100]})
@requires(lambda qty, price: qty >= 0 and price >= 0)
@ensures(lambda result, qty, price: 0 <= result <= qty * price + 1e-9)
@prop(lambda f, qty, price: math.isclose(f(qty, 2 * price), 2 * f(qty, price)))
def total(qty: int, price: float) -> float: ...
```
<!-- pinbehave:end -->
