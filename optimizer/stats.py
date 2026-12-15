"""Pure-stdlib paired statistical evaluation for CRSI continuations.

Implements the exact reporting protocol in Section 4.4 and Appendix C.4 of
arXiv:2611.18856v2:
- Mean paired difference (SIM minus baseline)
- Two-sided paired Student's t statistic, p-value, and 95% confidence interval
- Standardized paired effect size d_z = mean(diff) / sd(diff)
- Exact two-sided Wilcoxon signed-rank test enumerating all 2^n sign
  assignments with average ranks for ties (for n <= 16; tie-corrected normal
  approximation when n > 16).
"""

from __future__ import annotations

import math
from dataclasses import asdict, dataclass
from typing import Any, Sequence


@dataclass(frozen=True)
class PairedComparison:
    n: int
    mean_baseline: float
    mean_treatment: float
    mean_diff: float
    sd_diff: float
    dz: float
    t_stat: float
    df: int
    t_p_value: float
    ci_95_low: float
    ci_95_high: float
    signed_rank_p_value: float
    signed_rank_exact: bool
    wins: int
    ties: int
    losses: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _betacf(a: float, b: float, x: float) -> float:
    """Continued fraction evaluation for the regularized incomplete beta function."""
    max_iter = 200
    eps = 3.0e-12
    fpmin = 1.0e-30
    qab = a + b
    qap = a + 1.0
    qam = a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < fpmin:
        d = fpmin
    d = 1.0 / d
    h = d
    for m in range(1, max_iter + 1):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < eps:
            break
    return h


def _betai(a: float, b: float, x: float) -> float:
    """Regularized incomplete beta function I_x(a, b)."""
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    bt = math.exp(
        math.lgamma(a + b)
        - math.lgamma(a)
        - math.lgamma(b)
        + a * math.log(x)
        + b * math.log(1.0 - x)
    )
    if x < (a + 1.0) / (a + b + 2.0):
        return bt * _betacf(a, b, x) / a
    return 1.0 - bt * _betacf(b, a, 1.0 - x) / b


def student_t_two_sided_p(t_abs: float, df: int) -> float:
    """Exact two-sided p-value for Student's t distribution."""
    if df <= 0:
        raise ValueError("df must be positive")
    if math.isinf(t_abs):
        return 0.0
    x = df / (df + t_abs * t_abs)
    return min(1.0, max(0.0, _betai(0.5 * df, 0.5, x)))


def student_t_critical(alpha: float, df: int) -> float:
    """Two-sided critical value t_{1 - alpha/2, df} via bisection."""
    if not (0.0 < alpha < 1.0):
        raise ValueError("alpha must be in (0, 1)")
    lo, hi = 0.0, 1.0
    while student_t_two_sided_p(hi, df) > alpha:
        hi *= 2.0
    for _ in range(80):
        mid = 0.5 * (lo + hi)
        if student_t_two_sided_p(mid, df) > alpha:
            lo = mid
        else:
            hi = mid
    return 0.5 * (lo + hi)


def _average_ranks(values: Sequence[float]) -> list[float]:
    """1-based average ranks with ties."""
    indexed = sorted(enumerate(values), key=lambda pair: pair[1])
    ranks = [0.0] * len(values)
    i = 0
    while i < len(indexed):
        j = i
        while j + 1 < len(indexed) and indexed[j + 1][1] == indexed[i][1]:
            j += 1
        avg_rank = 0.5 * ((i + 1) + (j + 1))
        for k in range(i, j + 1):
            ranks[indexed[k][0]] = avg_rank
        i = j + 1
    return ranks


def wilcoxon_signed_rank_two_sided(diffs: Sequence[float]) -> tuple[float, bool]:
    """Two-sided Wilcoxon signed-rank p-value (exact 2^n enumeration for n <= 16)."""
    nonzero = [d for d in diffs if d != 0.0]
    m = len(nonzero)
    if m == 0:
        return 1.0, True
    abs_vals = [abs(d) for d in nonzero]
    ranks = _average_ranks(abs_vals)
    w_plus_obs = sum(r for d, r in zip(nonzero, ranks) if d > 0.0)
    total_rank = sum(ranks)
    obs_dev = abs(w_plus_obs - 0.5 * total_rank)

    if m <= 16:
        # Enumerate all 2^m sign assignments (matches Appendix C.4).
        # Use scaled integer ranks (2x) so equality checks are exact.
        int_ranks = [int(round(r * 2)) for r in ranks]
        total_int = sum(int_ranks)
        obs_dev_int = abs(sum(ir for d, ir in zip(nonzero, int_ranks) if d > 0.0) * 2 - total_int)
        # Subset-sum DP counts how many sign subsets achieve each positive sum.
        counts: dict[int, int] = {0: 1}
        for ir in int_ranks:
            nxt = dict(counts)
            for s, c in counts.items():
                nxt[s + ir] = nxt.get(s + ir, 0) + c
            counts = nxt
        extreme = sum(c for s, c in counts.items() if abs(2 * s - total_int) >= obs_dev_int)
        return min(1.0, extreme / float(1 << m)), True

    # Normal approximation with tie correction for large m.
    tie_counts: dict[float, int] = {}
    for v in abs_vals:
        tie_counts[v] = tie_counts.get(v, 0) + 1
    tie_term = sum(t * t * t - t for t in tie_counts.values())
    var = (m * (m + 1) * (2 * m + 1) - 0.5 * tie_term) / 24.0
    if var <= 0.0:
        return 1.0, False
    z = obs_dev / math.sqrt(var)
    p = math.erfc(z / math.sqrt(2.0))
    return min(1.0, max(0.0, p)), False


def paired_comparison(
    baseline: Sequence[float],
    treatment: Sequence[float],
    alpha: float = 0.05,
) -> PairedComparison:
    """Compute paired comparison statistics for ``treatment - baseline``."""
    if len(baseline) != len(treatment):
        raise ValueError("baseline and treatment must have equal length")
    n = len(baseline)
    if n < 2:
        raise ValueError("paired comparison requires at least 2 independent runs")
    diffs = [float(t) - float(b) for b, t in zip(baseline, treatment)]
    mean_b = sum(float(b) for b in baseline) / n
    mean_t = sum(float(t) for t in treatment) / n
    mean_d = sum(diffs) / n
    var_d = sum((d - mean_d) ** 2 for d in diffs) / (n - 1)
    sd_d = math.sqrt(var_d)
    if sd_d == 0.0:
        t_stat = math.inf if mean_d != 0.0 else 0.0
        dz = math.inf if mean_d != 0.0 else 0.0
        p_val = 0.0 if mean_d != 0.0 else 1.0
        half_width = 0.0
    else:
        se = sd_d / math.sqrt(n)
        t_stat = mean_d / se
        dz = mean_d / sd_d
        p_val = student_t_two_sided_p(abs(t_stat), n - 1)
        half_width = student_t_critical(alpha, n - 1) * se
    sr_p, sr_exact = wilcoxon_signed_rank_two_sided(diffs)
    return PairedComparison(
        n=n,
        mean_baseline=mean_b,
        mean_treatment=mean_t,
        mean_diff=mean_d,
        sd_diff=sd_d,
        dz=dz,
        t_stat=t_stat,
        df=n - 1,
        t_p_value=p_val,
        ci_95_low=mean_d - half_width,
        ci_95_high=mean_d + half_width,
        signed_rank_p_value=sr_p,
        signed_rank_exact=sr_exact,
        wins=sum(1 for d in diffs if d > 0.0),
        ties=sum(1 for d in diffs if d == 0.0),
        losses=sum(1 for d in diffs if d < 0.0),
    )
