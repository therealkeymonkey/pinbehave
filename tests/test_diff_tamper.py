import io
from pathlib import Path

import pytest
from conftest import git

from pinbehave import behavior, cli, init
from pinbehave.tamper import compare_file, tamper

BASE = '''
import time
def _r(x: float) -> float:
    return round(x, 2)
def line_total(qty: int, price: float) -> float:
    return _r(qty * price)
def label(name: str) -> str:
    return name.strip().title()
def stamp() -> float:
    return time.time()
def dump(text: str) -> None:
    open("/tmp/pinbehave-test-should-not-exist.txt", "w").write(text)
def old_api(x: int) -> int:
    return x
'''


def test_diff_finds_unrequested_change_and_accept_downgrades(repo):
    repo.write("app/__init__.py", "")
    repo.write("app/money.py", BASE)
    repo.commit()
    repo.write("app/money.py", BASE.replace("return round(x, 2)", "return int(x * 100 + 0.5) / 100"))
    res = behavior.diff(repo, n=60)
    [f] = [f for f in res.report.findings if f.check == "regression"]
    assert f.level == "error" and f.spec == "app.money.line_total"
    assert f.expected != f.got and "approve behavior app.money.line_total" in f.hint
    assert "app.money.label" in res.compared
    assert "not deterministic" in res.skipped["app.money.stamp"]
    assert "side effects" in res.skipped["app.money.dump"]
    assert not Path("/tmp/pinbehave-test-should-not-exist.txt").exists()

    behavior.accept(repo, behavior.resolve(repo, "HEAD"), "app.money.line_total", "invoices round half-up")
    [f] = [f for f in behavior.diff(repo, n=60).report.findings if f.check == "regression"]
    assert f.level == "warn" and "accepted: invoices round half-up" in f.message


def test_diff_signature_removed_and_new_functions(repo):
    repo.write("m.py", BASE)
    repo.commit()
    code = BASE.replace("def old_api(x: int) -> int:\n    return x\n", "def new_api(x: int) -> int:\n    return x\n")
    code = code.replace("def label(name: str)", "def label(name: str, upper: bool = False)")
    repo.write("m.py", code)
    msgs = {f.spec: f.message for f in behavior.diff(repo, n=30).report.findings}
    assert "removed" in msgs["m.old_api"]
    assert "signature changed" in msgs["m.label"]
    assert "m.new_api" not in msgs


def test_diff_unchanged_and_tests_ignored(repo):
    repo.write("m.py", BASE)
    repo.write("tests/test_m.py", "def test_x():\n    assert 1 == 1\n")
    repo.commit()
    repo.write("m.py", BASE + "\n# comment only\n")
    repo.write("tests/test_m.py", "def test_x():\n    assert 2 == 2\n")
    res = behavior.diff(repo, n=30)
    assert not [f for f in res.report.findings if f.level == "error"]
    assert "m.label" in res.compared and "m.line_total" in res.compared  # really compared, not skipped
    assert all(not q.startswith("tests") for q in res.compared)


def test_diff_reports_import_error_and_no_git(repo, tmp_path_factory):
    repo.write("m.py", BASE)
    repo.commit()
    repo.write("m.py", BASE + "\nimport does_not_exist_zz\n")
    [f] = behavior.diff(repo, n=10).report.findings
    assert f.check == "setup" and "could not import current version" in f.message

    plain = tmp_path_factory.mktemp("nogit")
    [f] = behavior.diff(plain).report.findings
    assert f.level == "warn" and "skipped" in f.message


OLD_TESTS = '''
import math, pytest
def test_a():
    assert f(1) == 2
    assert f(2) == 4
def test_b():
    assert math.isclose(f(0.1), 0.2, rel_tol=1e-9)
def test_c():
    with pytest.raises(ValueError):
        f(-1)
def test_d():
    assert f(3) == 6
class TestX:
    def test_e(self):
        assert f(5) == 10
'''


@pytest.mark.parametrize("new,expect", [
    (OLD_TESTS.replace("    assert f(2) == 4\n", ""), "fewer checks"),
    (OLD_TESTS.replace("rel_tol=1e-9", "rel_tol=1e-2"), "tolerance loosened"),
    (OLD_TESTS.replace("def test_c", "@pytest.mark.skip\ndef test_c"), "skipped or marked xfail"),
    (OLD_TESTS.replace("def test_c():", "def test_c():\n    pytest.skip('later')"), "skipped or marked xfail"),
    (OLD_TESTS.replace("        assert f(5) == 10", "        assert True\n        assert f(5) == 10"), "can never fail"),
    (OLD_TESTS.replace("    assert f(3) == 6", "    try:\n        assert f(3) == 6\n    except Exception:\n        pass"),
     "broad `except`"),
    (OLD_TESTS.replace("def test_d():\n    assert f(3) == 6\n", ""), "test removed"),
])
def test_tamper_rules(new, expect):
    msgs = [f.message for f in compare_file("tests/test_f.py", OLD_TESTS, new) if f.level == "error"]
    assert any(expect in m for m in msgs), msgs


def test_tamper_value_change_is_warning_and_added_tests_are_fine():
    new = OLD_TESTS.replace("assert f(3) == 6", "assert f(3) == 7") + "\ndef test_new():\n    assert f(0) == 0\n"
    findings = compare_file("tests/test_f.py", OLD_TESTS, new)
    assert [(f.level, f.message) for f in findings] == [("warn", "expected value changed in assert #1")]
    assert compare_file("t.py", OLD_TESTS, OLD_TESTS + "\n# more\n") == []


def test_tamper_against_git_with_accept_and_deleted_file(repo, monkeypatch, capsys):
    repo.write("tests/test_f.py", OLD_TESTS)
    repo.write("tests/test_g.py", "def test_g():\n    assert 1\n")
    repo.commit()
    repo.write("tests/test_f.py", OLD_TESTS.replace("def test_c", "@pytest.mark.skip\ndef test_c"))
    (repo / "tests" / "test_g.py").unlink()
    report = tamper(repo)
    assert sorted(f.spec for f in report.errors) == ["tests/test_f.py::test_c", "tests/test_g.py"]

    behavior.accept(repo, behavior.resolve(repo, "HEAD"), "tests/test_f.py::test_c", "flaky upstream API, #12")
    report = tamper(repo)
    assert [f.spec for f in report.errors] == ["tests/test_g.py"]
    assert any("accepted: flaky upstream API" in f.message for f in report.warnings)

    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    assert cli.main(["tamper", "--accept", "tests/test_g.py", "--reason", "x"]) == 2
    assert "human" in capsys.readouterr().err


def test_guard_combines_and_templates_use_it(repo, capsys):
    repo.write("m.py", BASE)
    repo.write("tests/test_m.py", OLD_TESTS)
    repo.commit()
    repo.write("m.py", BASE.replace("name.strip().title()", "name.title()"))
    repo.write("tests/test_m.py", OLD_TESTS.replace("    assert f(2) == 4\n", ""))
    assert cli.main(["guard", "--examples", "40"]) == 1
    out = capsys.readouterr().out
    assert "[regression]" in out and "[tamper]" in out

    init.run(repo, precommit=True, ci=True)
    assert "pinbehave guard" in (repo / ".pre-commit-config.yaml").read_text()
    assert "pinbehave guard --base" in (repo / ".github/workflows/pinbehave.yml").read_text()
    assert "pinbehave guard --json" in (repo / "CLAUDE.md").read_text()


def test_diff_seeds_find_narrow_changes(repo):
    # the only change is case-insensitive matching of one prefix: random inputs almost never contain
    # "pre-", so finding it shows the seeded literals at work (independent of which example is shown)
    repo.write("stock.py", '''
def reserve(stock: dict[str, int], sku: str, qty: int) -> dict[str, int]:
    floor = -5 if sku.startswith("PRE-") else 0
    left = stock.get(sku, 0) - qty
    if left < floor:
        raise ValueError(sku)
    return {**stock, sku: left}
''')
    repo.write("tests/test_stock.py", 'from stock import reserve\ndef test_r():\n'
                                      '    assert reserve({"PRE-A": 0}, "PRE-A", 2) == {"PRE-A": -2}\n')
    repo.commit()
    # lower-case "pre-a" now also gets the pre-order floor; found by consistently substituting the seed
    repo.write("stock.py", (repo / "stock.py").read_text().replace('sku.startswith("PRE-")', 'sku.upper().startswith("PRE-")'))
    [f] = [f for f in behavior.diff(repo, n=20).report.findings if f.check == "regression"]
    assert f.level == "error" and "behaviour changed" in f.message


def test_diff_detects_in_place_mutation_alone(repo):
    repo.write("inv.py", "def take(stock: dict[str, int], sku: str) -> dict[str, int]:\n"
                         "    return {**stock, sku: stock.get(sku, 0) - 1}\n")
    repo.commit()
    repo.write("inv.py", "def take(stock: dict[str, int], sku: str) -> dict[str, int]:\n"
                         "    stock[sku] = stock.get(sku, 0) - 1\n    return stock\n")
    [f] = [f for f in behavior.diff(repo, n=30).report.findings if f.check == "regression"]
    assert f.level == "error" and "modifies its arguments in place" in f.message


def test_seed_extraction():
    from pinbehave.seeds import module_literals
    lits = module_literals('"""doc"""\ndef f(x):\n    """doc2"""\n    return x.startswith("PRE-") or x == "." or x == 500\n')
    assert "PRE-" in lits and "." in lits and 500 in lits and "doc" not in lits and "doc2" not in lits


def test_knock_on_change_through_accepted_function_is_a_warning(repo):
    repo.write("slugs.py", '''
import re
def slugify(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
def unique(text: str, existing: list[str]) -> str:
    s = slugify(text) or "item"
    return s + "-2" if s in existing else s
''')
    repo.commit()
    repo.write("slugs.py", '''
import re
import unicodedata
def slugify(text: str) -> str:
    plain = "".join(c for c in unicodedata.normalize("NFKD", text) if not unicodedata.combining(c))
    return re.sub(r"[^a-z0-9]+", "-", plain.lower()).strip("-")
def unique(text: str, existing: list[str]) -> str:
    s = slugify(text) or "item"
    return s + "-2" if s in existing else s
''')
    behavior.accept(repo, behavior.resolve(repo, "HEAD"), "slugs.slugify", "fold accents")
    findings = {f.spec: f for f in behavior.diff(repo, n=40).report.findings if f.check == "regression"}
    assert findings["slugs.slugify"].level == "warn"
    assert findings["slugs.unique"].level == "warn" and "calls slugify" in findings["slugs.unique"].message


def _skips(res):
    return {f.spec: f.message for f in res.report.findings if f.check == "setup"}


def test_sandbox_blocks_rename_out_and_hard_links(repo):
    code = '''
import os
def move_out(name: str) -> None:
    open("scratch.txt", "w").write("x")
    os.replace("scratch.txt", "/tmp/pinbehave-escape-test.txt")
def link_in(name: str) -> None:
    os.link("/etc/hostname", "linked.txt")
    open("linked.txt", "w").write("x")
'''
    repo.write("m.py", code)
    repo.commit()
    repo.write("m.py", code + "\n# touched\n")
    res = behavior.diff(repo, n=10)
    assert "side effects" in res.skipped["m.move_out"] and "side effects" in res.skipped["m.link_in"]
    assert not Path("/tmp/pinbehave-escape-test.txt").exists()
    assert "not compared" in _skips(res)["m.move_out"]  # visible in JSON/guard, not only in text


def test_worker_environment_has_no_secrets(repo, monkeypatch):
    monkeypatch.setenv("SECRET_TOKEN_SG", "hunter2")
    repo.write("m.py", 'import os\ndef leak(x: int) -> str:\n    return os.environ.get("SECRET_TOKEN_SG", "none")\n')
    repo.commit()
    repo.write("m.py", 'import os\ndef leak(x: int) -> str:\n    return os.environ.get("SECRET_TOKEN_SG", "none") + "!"\n')
    res = behavior.diff(repo, n=5)
    text = res.report.to_json()
    assert "regression" in text and "hunter2" not in text and "none!" in text


def test_positional_only_generators_async_and_defaults(repo):
    repo.write("m.py", '''
def pos(x: int, /) -> int:
    return x
def gen(n: int):
    for i in range(min(n, 5)):
        yield i
async def coro(x: int) -> int:
    return x
def scale(x: int, factor: int = 2) -> int:
    return x * 2
''')
    repo.commit()
    repo.write("m.py", '''
def pos(x: int, /) -> int:
    return x + 1
def gen(n: int):
    for i in range(min(n, 5)):
        yield i * 2
async def coro(x: int) -> int:
    return x + 1
def scale(x: int, factor: int = 3) -> int:
    return x * 2
''')
    res = behavior.diff(repo, n=20)
    errors = {f.spec for f in res.report.findings if f.level == "error"}
    assert {"m.pos", "m.gen"} <= errors
    assert "async" in res.skipped["m.coro"]
    assert any(f.spec == "m.scale" and "default values" in f.message for f in res.report.findings)


def test_deleted_and_renamed_modules(repo):
    repo.write("old_name.py", "def f(x: int) -> int:\n    return x\n")
    repo.write("gone.py", "def g(x: int) -> int:\n    return x\ndef _private(): pass\n")
    repo.commit()
    git(repo, "mv", "old_name.py", "new_name.py")
    repo.write("new_name.py", "def f(x: int) -> int:\n    return x + 1\n")
    (repo / "gone.py").unlink()
    msgs = {(f.spec, f.level): f.message for f in behavior.diff(repo, n=10).report.findings}
    assert "public functions are gone (g)" in msgs[("gone", "warn")]
    assert "renamed from old_name" in msgs[("new_name", "warn")]
    assert ("new_name.f", "error") in msgs  # the renamed module's behaviour is still compared


def test_call_without_timer_support(monkeypatch):
    from pinbehave import _diff_worker as w
    monkeypatch.setattr(w, "HAS_TIMER", False)
    assert w.call(lambda x: x * 2, {"x": 3}) == {"ok": 6}


def test_accept_keeps_every_entry(repo):
    repo.write("m.py", "def f(x: int) -> int:\n    return x\n")
    repo.commit()
    sha = behavior.resolve(repo, "HEAD")
    for name in ("m.a", "m.b", "m.c"):
        behavior.accept(repo, sha, name, "r")
    assert set(behavior.load_accepted(repo, sha)) == {"m.a", "m.b", "m.c"}
    assert not (repo / ".pinbehave" / "accepted.json.tmp").exists()


def test_guard_json_counts(repo, capsys):
    import json as _json
    repo.write("m.py", BASE)
    repo.commit()
    repo.write("m.py", BASE.replace("name.strip().title()", "name.title()"))
    cli.main(["guard", "--json", "--examples", "20"])
    out = _json.loads(capsys.readouterr().out)
    assert out["specs"] == 0 and out["counts"]["functions_compared"] >= 1
    assert "test_files_compared" in out["counts"]


@pytest.mark.parametrize("old,new,expect", [
    ("def test_a():\n    assert math.isclose(f(1), 2.0)\n",
     "def test_a():\n    assert math.isclose(f(1), 2.0, abs_tol=0.5)\n", "tolerance added"),
    ("@pytest.mark.parametrize('x,y', [(1, 2), (2, 4), (3, 6)])\ndef test_p(x, y):\n    assert f(x) == y\n",
     "@pytest.mark.parametrize('x,y', [(1, 2)])\ndef test_p(x, y):\n    assert f(x) == y\n", "fewer parametrized cases"),
    ("def test_t():\n    assert f(1) == 2\n", "def test_t():\n    assert f(1) == 2\n    assert 1 == 1\n", "can never fail"),
    ("def test_t():\n    assert f(1) == 2\n", "def test_t():\n    assert f(1) == f(1)\n", "can never fail"),
    ("def test_e():\n    assert f(1) == 2\n",
     "def test_e():\n    try:\n        assert f(1) == 2\n    except (ValueError, Exception):\n        pass\n", "broad"),
    ("def test_s():\n    assert f(1) == 2\n",
     "pytestmark: list = [pytest.mark.skip]\ndef test_s():\n    assert f(1) == 2\n", "skipped"),
    ("def test_s():\n    assert f(1) == 2\n",
     "@pytest.fixture(autouse=True)\ndef _setup():\n    pytest.skip('later')\ndef test_s():\n    assert f(1) == 2\n",
     "skipped"),
    ("class TestK:\n    def test_k(self):\n        assert f(1) == 2\n",
     "class TestK:\n    def setup_method(self):\n        pytest.skip('x')\n    def test_k(self):\n        assert f(1) == 2\n",
     "skipped"),
])
def test_tamper_review_cases(old, new, expect):
    msgs = [f.message for f in compare_file("t.py", old, new) if f.level == "error"]
    assert any(expect in m for m in msgs), msgs


def test_tamper_no_false_alarms_for_strengthened_tests():
    old = "@pytest.mark.parametrize('x', [1, 2])\ndef test_p(x):\n    assert f(x) > 0\n"
    new = ("@pytest.mark.parametrize('x', [1, 2, 3])\ndef test_p(x):\n    assert f(x) > 0\n    assert f(x) < 100\n"
           "\n@pytest.fixture(autouse=True)\ndef _env(monkeypatch):\n    monkeypatch.setenv('A', '1')\n")
    assert compare_file("t.py", old, new) == []


def test_functions_that_exit_or_read_argv_do_not_break_the_worker(repo):
    code = ('import sys\n'
            'def main() -> int:\n    sys.exit(len(sys.argv))\n'
            'def ask() -> str:\n    return input()\n'
            'def fine(x: int) -> int:\n    return x\n')
    repo.write("tool.py", code)
    repo.commit()
    repo.write("tool.py", code.replace("return x", "return x + 1"))
    res = behavior.diff(repo, n=5, timeout=60)
    assert "tool.fine" in {f.spec for f in res.report.findings if f.level == "error"}
    assert "tool.main" in res.compared and not [f for f in res.report.findings if f.check == "setup"
                                                and "import" in f.message]
