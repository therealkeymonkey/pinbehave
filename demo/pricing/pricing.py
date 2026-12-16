"""Demo: the reference example agents are pointed at."""

import math

from hypothesis import strategies as st

from pinbehave import ensures, prop, requires, spec


@spec("PRICE-001",
      intent="Order total: quantity times unit price. 10% off when quantity is over 100, "
             "15% off when quantity is over 500 (the discount applies to the whole order).",
      boundaries={"qty": [100, 500]})
@requires(lambda qty, price: 0 <= qty <= 100_000 and 0 <= price <= 10_000)
@ensures(lambda result, qty, price: 0 <= result <= qty * price + 1e-9)
@ensures(lambda result, qty, price: qty > 100 or math.isclose(result, qty * price),
         desc="no discount at or below 100 units")
@prop(lambda f, qty, price: math.isclose(f(qty, 2 * price), 2 * f(qty, price), abs_tol=1e-9),
      desc="total scales linearly with price")
def total(qty: int, price: float) -> float:
    if qty > 500:
        return qty * price * 0.85
    if qty > 100:
        return qty * price * 0.90
    return qty * price


@spec("PRICE-002",
      intent="Split an amount in cents between n people as evenly as possible. "
             "Shares add up exactly to the amount, differ by at most one cent, "
             "and larger shares come first.",
      strategies={"n": st.integers(1, 100)})
@requires(lambda cents, n: cents >= 0 and 1 <= n <= 100)
@ensures(lambda result, cents: sum(result) == cents, desc="shares add up to the amount")
@ensures(lambda result, n: len(result) == n, desc="one share per person")
@ensures(lambda result: max(result) - min(result) <= 1, desc="shares differ by at most one cent")
@ensures(lambda result: result == sorted(result, reverse=True), desc="larger shares first")
def split_cents(cents: int, n: int) -> list[int]:
    base, extra = divmod(cents, n)
    return [base + 1] * extra + [base] * (n - extra)
