#!/usr/bin/env python3
# Project:   grippo
# File:      scripts/fp_bounds.py
# Purpose:   Print exact one-sided Clopper-Pearson bounds and Stirling errors for the fp tests
# Language:  Python
#
# License:   Apache-2.0
# Copyright: (c) 2026 HYPERI PTY LIMITED

"""Print the reference values crates/grippo-testkit/src/fp.rs checks against.

Each bound is the root of the binomial CDF at its alpha, summed in 80-digit
decimal arithmetic and bisected to 36 digits, so float rounding plays no part.
A tail is summed from its first term outward until a term no longer moves it.
`ln n!` is exact below 1000 and Stirling's series with ten Bernoulli terms
above. The Stirling errors are the table `stirlerr` reads for 1 to 15.

    scripts/fp_bounds.py
"""

from decimal import Decimal, getcontext
from fractions import Fraction
from math import factorial

getcontext().prec = 80
D = Decimal
BIG = 4294967295
UPPER = [
    (0, 1, "0.05"),
    (0, 2, "0.05"),
    (0, 6, "0.05"),
    (0, 50, "0.05"),
    (0, 1000, "0.05"),
    (1, 10, "0.05"),
    (5, 10, "0.05"),
    (32, 50, "0.05"),
    (48, 50, "0.05"),
    (3, 200, "0.05"),
    (1, 50, "0.05"),
    (500, 1000, "0.05"),
    (30, 59068, "0.05"),
    (3, BIG, "0.05"),
    (30, BIG, "0.05"),
    (500000, 1000000, "0.05"),
    (BIG - 3, BIG, "0.05"),
    (5, 10, "0.002"),
    (500000, 1000000, "0.002"),
]
LOWER = [
    (48, 50, "0.05"),
    (5, 5, "0.05"),
    (1, 10, "0.05"),
    (500, 1000, "0.05"),
    (3, BIG, "0.05"),
    (500000, 1000000, "0.05"),
    (BIG - 3, BIG, "0.05"),
    (48, 50, "0.002"),
]
BERNOULLI = [
    Fraction(1, 6),
    Fraction(-1, 30),
    Fraction(1, 42),
    Fraction(-1, 30),
    Fraction(5, 66),
    Fraction(-691, 2730),
    Fraction(7, 6),
    Fraction(-3617, 510),
    Fraction(43867, 798),
    Fraction(-174611, 330),
]


def pi() -> Decimal:
    """Pi to the working precision, by Machin's formula."""

    def atan_inv(x: int) -> Decimal:
        total, term, n, sign = D(0), D(1) / x, 1, 1
        x2 = x * x
        while term > D(10) ** -85:
            total += sign * term / n
            term /= x2
            n += 2
            sign = -sign
        return total

    return 4 * (4 * atan_inv(5) - atan_inv(239))


LN_2PI = (2 * pi()).ln()


def ln_fact(n: int) -> Decimal:
    """ln n!, exact below 1000, else Stirling's series."""
    if n < 1000:
        return D(factorial(n)).ln()
    z = D(n + 1)
    total = (z - D("0.5")) * z.ln() - z + LN_2PI / 2
    for k, b in enumerate(BERNOULLI, start=1):
        total += D(b.numerator) / D(b.denominator) / (2 * k * (2 * k - 1) * z ** (2 * k - 1))
    return total


def term(i: int, n: int, p: Decimal) -> Decimal:
    """P(X = i) for X ~ Binomial(n, p)."""
    q = 1 - p
    ln_t = ln_fact(n) - ln_fact(i) - ln_fact(n - i)
    if i:
        ln_t += i * p.ln()
    if n - i:
        ln_t += (n - i) * q.ln()
    return ln_t.exp()


def tail(k: int, n: int, p: Decimal, down: bool) -> Decimal:
    """P(X = k) and the terms past it, down to 0 or up to n, summed outward."""
    q = 1 - p
    t = term(k, n, p)
    total, i = D(0), k
    while True:
        total += t
        j = i - 1 if down else i + 1
        if j < 0 or j > n:
            return total
        t *= D(i) / D(n - j) * q / p if down else D(n - i) / D(j) * p / q
        if t <= total * D(10) ** -45 and (i < n * p if down else i > n * p):
            return total
        i = j


def cdf(k: int, n: int, p: Decimal) -> Decimal:
    """P(X <= k)."""
    if k >= n:
        return D(1)
    if k <= n * p:
        return tail(k, n, p, down=True)
    return 1 - tail(k + 1, n, p, down=False)


def root(f, alpha: Decimal, rising: bool) -> Decimal:
    """The p in (0, 1) where f(p) crosses alpha, f rising or falling in p."""
    lo, hi = D(0), D(1)
    for _ in range(120):
        mid = (lo + hi) / 2
        if (f(mid) < alpha) == rising:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2


for k, n, a in UPPER:
    print(f"upper ({k}, {n}, {a}, {root(lambda p, k=k, n=n: cdf(k, n, p), D(a), rising=False):.30e}),")
for k, n, a in LOWER:
    print(f"lower ({k}, {n}, {a}, {root(lambda p, k=k, n=n: 1 - cdf(k - 1, n, p), D(a), rising=True):.30e}),")
for n in range(1, 16):
    err = ln_fact(n) - (n + D("0.5")) * D(n).ln() + n - LN_2PI / 2
    print(f"stirlerr {n} {err:.25e}")
print(f"ln_2pi {LN_2PI:.25e}")
