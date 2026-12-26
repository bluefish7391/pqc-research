#!/usr/bin/env python3
"""
run_h1_contrast.py

Tests H1: under baseline conditions (network_condition == "B1",
concurrent_users == 10), hybrid TLS does not show *substantial*
degradation relative to classical TLS, on throughput and each of the
pre-specified latency percentiles.

--- Why this replaced the original pooled-variance version ---
The original version fit a single saturated model across all 24 cells
and tested the classical-vs-hybrid contrast using that model's *pooled*
residual variance. On the current dataset the B4 (200ms/5% loss) cells
are far noisier than the clean-network baseline cells, so pooling
inflated the standard error at baseline by roughly two orders of
magnitude (checked against p95_latency_ms: pooled SE was ~290x the
baseline cells' own Welch SE). That produced non-significant results
for a difference that is, within the baseline cells themselves, highly
significant and consistent across all repetitions.

This version instead runs a per-outcome Welch's t-test using *only* the
two baseline cells' own repetitions -- no pooling across noisier cells,
and no assumption the two cells share a common variance. This is
appropriate now that every cell has >= 10 repetitions (an internal-pilot
design; see project notes), which gives Welch's test enough per-cell
degrees of freedom to be trustworthy on its own.

--- Why this is a non-inferiority test, not a two-sided difference test ---
H1 claims "not substantial degradation," not "no difference." A
two-sided test of "difference == 0" is the wrong instrument for that:
with enough repetitions it will flag any nonzero difference as
"significant" even if small and operationally harmless, and it treats
hybrid being *better* than classical (which would not violate H1) the
same as hybrid being worse.

Instead, each outcome is tested as a one-sided non-inferiority
comparison against a pre-specified margin (OUTCOME_SPECS below):
    - Latency outcomes (higher = worse for hybrid):
        H0: (hybrid_mean - classical_mean) >= margin
        H1: (hybrid_mean - classical_mean) <  margin
      Rejecting H0 supports "hybrid's degradation is less than margin."
    - Throughput (lower = worse for hybrid):
        H0: (hybrid_mean - classical_mean) <= -margin
        H1: (hybrid_mean - classical_mean) >  -margin
      Rejecting H0 supports "hybrid's shortfall is less than margin."

margin_fraction values below are PLACEHOLDERS (fraction of the classical
baseline mean). Replace them with a justified value (deployment-relevant
threshold, or published PQ-TLS overhead figures) before these results
are used to support or reject H1 -- this is an open decision, not
something this script can determine on its own.

H1 is treated as a CONJUNCTION across all outcomes: it is supported only
if every pre-specified outcome's non-inferiority test rejects H0 at
alpha = 0.05. Because it's defined this way (not "any one outcome
passes"), no multiple-comparison correction is applied -- matching the
original script's framing of H1 as a single, pre-planned comparison.

Usage:
    python3 run_h1_contrast.py trial_metrics.csv
    python3 run_h1_contrast.py trial_metrics.csv --output h1_results.txt
"""

import argparse
import sys

import pandas as pd
from statsmodels.stats.weightstats import ttest_ind, CompareMeans, DescrStatsW

# -- COLUMN MAPPING (matches run_anova.py) --------------------------------
COL_KEM     = "kem_group"
COL_USERS   = "concurrent_users"
COL_NETWORK = "network_condition"
COL_REP     = "repetition"

VALID_NETWORK_LABELS = {"B1", "B2", "B3", "B4"}

# H1 baseline cell definition
BASELINE_NETWORK = "B1"
BASELINE_USERS = 10

# Each outcome: whether hybrid degrades by going UP (latency) or DOWN
# (throughput), and the non-inferiority margin as a fraction of the
# classical baseline mean. *** PLACEHOLDER VALUES -- see docstring. ***
OUTCOME_SPECS = {
    "p50_latency_ms":  {"worse_if": "higher", "margin_fraction": 0.20},
    "p90_latency_ms":  {"worse_if": "higher", "margin_fraction": 0.20},
    "p95_latency_ms":  {"worse_if": "higher", "margin_fraction": 0.20},
    "throughput_rps":  {"worse_if": "lower",  "margin_fraction": 0.05},
}

ALPHA = 0.05


def prepare_dataframe(csv_path: str) -> pd.DataFrame:
    df = pd.read_csv(csv_path)

    required = [COL_KEM, COL_USERS, COL_NETWORK, COL_REP] + list(OUTCOME_SPECS)
    missing = [c for c in required if c not in df.columns]
    if missing:
        sys.exit(f"ERROR: CSV is missing expected column(s): {missing}")

    bad_labels = set(df[COL_NETWORK].unique()) - VALID_NETWORK_LABELS
    if bad_labels:
        sys.exit(
            f"ERROR: unexpected network_condition label(s) found: {bad_labels}. "
            f"Expected only {VALID_NETWORK_LABELS}."
        )

    for col in [COL_KEM, COL_NETWORK, COL_USERS]:
        df[col] = df[col].astype("category")

    return df


def get_kem_labels(df: pd.DataFrame):
    kem_levels = df[COL_KEM].cat.categories.tolist()
    if len(kem_levels) != 2:
        sys.exit(f"ERROR: expected exactly 2 kem_group levels, found {kem_levels}")
    classical_label = next((l for l in kem_levels if "class" in l.lower()), kem_levels[0])
    hybrid_label = next((l for l in kem_levels if l != classical_label), kem_levels[1])
    return classical_label, hybrid_label


def run_one_outcome(df: pd.DataFrame, outcome: str, spec: dict, classical_label: str, hybrid_label: str):
    """
    Runs the one-sided non-inferiority Welch test for a single outcome,
    using only the two baseline cells' own repetitions (no pooling
    across other cells).
    """
    baseline_mask = (df[COL_NETWORK] == BASELINE_NETWORK) & (df[COL_USERS] == BASELINE_USERS)
    classical_vals = df.loc[baseline_mask & (df[COL_KEM] == classical_label), outcome].dropna()
    hybrid_vals = df.loc[baseline_mask & (df[COL_KEM] == hybrid_label), outcome].dropna()

    if len(classical_vals) < 2 or len(hybrid_vals) < 2:
        sys.exit(
            f"ERROR: baseline cell for {outcome} has too few repetitions "
            f"(classical n={len(classical_vals)}, hybrid n={len(hybrid_vals)}) "
            f"to estimate a per-cell variance. This test requires >=2 reps "
            f"per baseline cell, and is only trustworthy with several more."
        )

    classical_mean = classical_vals.mean()
    hybrid_mean = hybrid_vals.mean()
    raw_diff = hybrid_mean - classical_mean
    margin = spec["margin_fraction"] * classical_mean

    if spec["worse_if"] == "higher":
        # H0: diff >= margin   vs   H1: diff < margin
        alternative = "smaller"
        value = margin
    elif spec["worse_if"] == "lower":
        # H0: diff <= -margin   vs   H1: diff > -margin
        alternative = "larger"
        value = -margin
    else:
        raise ValueError(f"Unknown 'worse_if' for {outcome}: {spec['worse_if']}")

    tstat, pvalue, dof = ttest_ind(
        hybrid_vals, classical_vals,
        alternative=alternative, usevar="unequal", value=value,
    )

    # Two-sided 90% CI for the raw difference, reported alongside the
    # one-sided 5% test (the relevant bound of this CI corresponds to the
    # one-sided alpha=0.05 rejection boundary).
    cm = CompareMeans(DescrStatsW(hybrid_vals), DescrStatsW(classical_vals))
    ci_low, ci_high = cm.tconfint_diff(alpha=2 * ALPHA, usevar="unequal")

    passed = pvalue < ALPHA

    return {
        "outcome": outcome,
        "classical_mean": classical_mean, "classical_sd": classical_vals.std(ddof=1), "classical_n": len(classical_vals),
        "hybrid_mean": hybrid_mean, "hybrid_sd": hybrid_vals.std(ddof=1), "hybrid_n": len(hybrid_vals),
        "raw_diff": raw_diff, "margin": margin, "worse_if": spec["worse_if"],
        "tstat": tstat, "pvalue": pvalue, "dof": dof,
        "ci_low": ci_low, "ci_high": ci_high,
        "passed": passed,
    }


def format_result(r: dict, classical_label: str, hybrid_label: str) -> str:
    lines = []
    lines.append(f"H1 non-inferiority test for {r['outcome']}")
    lines.append(f"  (baseline: {COL_NETWORK}={BASELINE_NETWORK}, {COL_USERS}={BASELINE_USERS}; "
                 f"hybrid is worse if {r['worse_if']})")
    lines.append(f"  {classical_label}: mean={r['classical_mean']:.4f}  sd={r['classical_sd']:.4f}  n={r['classical_n']}")
    lines.append(f"  {hybrid_label}:    mean={r['hybrid_mean']:.4f}  sd={r['hybrid_sd']:.4f}  n={r['hybrid_n']}")
    lines.append(f"  raw diff ({hybrid_label} - {classical_label}) = {r['raw_diff']:.4f}")
    lines.append(f"  non-inferiority margin = {r['margin']:.4f} "
                 f"({r['margin']/r['classical_mean']*100:.0f}% of classical mean -- PLACEHOLDER, must be justified)")
    lines.append(f"  Welch t = {r['tstat']:.3f}, df = {r['dof']:.1f}, one-sided p = {r['pvalue']:.4g}")
    lines.append(f"  90% CI for raw diff: ({r['ci_low']:.4f}, {r['ci_high']:.4f})")
    verdict = "PASS (non-inferior at alpha=0.05)" if r["passed"] else "FAIL (cannot claim non-inferiority at alpha=0.05)"
    lines.append(f"  Verdict: {verdict}")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("csv_path", help="Path to the master per-trial metrics CSV")
    parser.add_argument("--output", default="h1_results.txt", help="Path to write results (default: h1_results.txt)")
    args = parser.parse_args()

    df = prepare_dataframe(args.csv_path)
    classical_label, hybrid_label = get_kem_labels(df)

    output_lines = [
        "H1: Under low-latency, low-loss conditions with minimal concurrent load, "
        "hybrid TLS will not exhibit substantial throughput and latency degradation "
        "relative to classical TLS.\n",
        "NOTE: margin_fraction values in OUTCOME_SPECS are placeholders and must be "
        "replaced with justified values before these results are used to support or "
        "reject H1.\n",
    ]

    all_results = []
    for outcome, spec in OUTCOME_SPECS.items():
        result = run_one_outcome(df, outcome, spec, classical_label, hybrid_label)
        all_results.append(result)

        text = format_result(result, classical_label, hybrid_label)
        print(f"\n{'=' * 70}\n{text}\n{'=' * 70}")
        output_lines.append(text + "\n")

    h1_supported = all(r["passed"] for r in all_results)
    summary = (
        f"\n{'#' * 70}\n"
        f"H1 overall verdict (conjunction across all {len(all_results)} outcomes): "
        f"{'SUPPORTED' if h1_supported else 'NOT SUPPORTED'}\n"
        f"{'#' * 70}"
    )
    print(summary)
    output_lines.append(summary)

    with open(args.output, "w") as f:
        f.writelines(line + "\n" for line in output_lines)
    print(f"\nResults written to {args.output}")


if __name__ == "__main__":
    main()