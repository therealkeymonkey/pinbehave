# Contributing to pinbehave

Thanks for helping. pinbehave is an early prototype, so issues that question the design are as welcome as code.

## Setup

```bash
git clone https://github.com/therealkeymonkey/pinbehave && cd pinbehave
pip install -e '.[dev]'
pytest
```

## What helps most

- **Results from `bench/`.** Run the experiment with any model and open an issue with the results table. Whether pinbehave actually helps is still an open question.
- **New stand-ins** for the degenerate audit (`src/pinbehave/degenerate.py`), with a test showing a weak property set they expose.
- **Features from the "Not built yet" list** in the README. Open an issue first so we can agree on the API.
- **Reports of false alarms:** cases where pinbehave flagged correct code.

## Guidelines

- Add or update tests for every change. `pytest` must pass.
- Keep the JSON report schema (`pinbehave.report.SCHEMA`) backward compatible, or call out the break in the PR.
- Keep messages and hints short and actionable. A model reads them.
- Never commit approved files under `specs/locked/` that you didn't review yourself.
