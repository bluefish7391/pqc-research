#!/usr/bin/env python3
"""
run_h1_contrast.py

Tests H1: classical vs. hybrid TLS, at baseline conditions only
(network_condition == "B1", concurrent_users == 10).

This is a single, pre-planned comparison -- no multiple-comparison
correction is applied, per the research plan's confirmatory analysis
section (H1's test is the simple-effects comparison at baseline, not
the overall KEM main effect).

Approach: rather than hand-deriving sum-to-zero contrast codes for a
24-parameter (2x4x3, saturated) model, this reuses the *exact* design
matrix patsy built when fitting the model (model.model.data.design_info)
to construct the two rows corresponding to the classical/B1/10-users and
hybrid/B1/10-users cells. Their difference is a linear combination of
the model's coefficients, which model.t_test() evaluates using the
model's pooled residual variance and degrees of freedom -- not just the
handful of repetitions in the baseline cell.

Because the model is saturated (24 parameters == 24 cells), this
contrast's point estimate is mathematically guaranteed to equal the raw
difference between the two cells' means. This script checks that
explicitly after each test, as a correctness sanity check.

Usage:
    python3 run_h1_contrast.py trial_metrics.csv
    python3 run_h1_contrast.py trial_metrics.csv --output h1_results.txt
"""

import argparse
import sys

import pandas as pd
import patsy
import statsmodels.formula.api as smf

# -- COLUMN MAPPING (matches run_anova.py) --------------------------------
COL_KEM     = "kem_group"
COL_USERS   = "concurrent_users"
COL_NETWORK = "network_condition"
COL_REP     = "repetition"
OUTCOME_COLS = ["p50_latency_ms", "p90_latency_ms", "p95_latency_ms"]

VALID_NETWORK_LABELS = {"B1", "B2", "B3", "B4"}

# H1 baseline cell definition
BASELINE_NETWORK = "B1"
BASELINE_USERS = 10


def prepare_dataframe(csv_path: str) -> pd.DataFrame:
    df = pd.read_csv(csv_path)

    required = [COL_KEM, COL_USERS, COL_NETWORK, COL_REP] + OUTCOME_COLS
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


def fit_model(df: pd.DataFrame, outcome: str):
    formula = (
        f"Q('{outcome}') ~ C({COL_KEM}, Sum) * C({COL_NETWORK}, Sum) * C({COL_USERS}, Sum)"
    )
    return smf.ols(formula, data=df).fit()


def run_h1_test(model, df: pd.DataFrame, outcome: str):
    """
    Builds the classical-vs-hybrid contrast at the baseline cell and
    returns (t_test_result, raw_mean_diff) so the caller can compare them.
    """
    kem_levels = df[COL_KEM].cat.categories.tolist()
    if len(kem_levels) != 2:
        sys.exit(f"ERROR: expected exactly 2 kem_group levels, found {kem_levels}")

    # Identify the actual category labels rather than hardcoding
    # "classical"/"hybrid" strings, in case of a naming difference.
    classical_label = next((l for l in kem_levels if "class" in l.lower()), kem_levels[0])
    hybrid_label = next((l for l in kem_levels if l != classical_label), kem_levels[1])

    newdata = pd.DataFrame({
        COL_KEM: [classical_label, hybrid_label],
        COL_NETWORK: [BASELINE_NETWORK, BASELINE_NETWORK],
        COL_USERS: [BASELINE_USERS, BASELINE_USERS],
    })

    # Reuse the model's exact design info so the sum-coding and
    # interaction columns line up identically to how it was fit.
    # (patsy attaches design_info to the exog dataframe it built, not to
    # model.data directly -- an easy place to guess wrong, as I just did.)
    design_info = model.model.data.orig_exog.design_info
    X_new = patsy.dmatrix(design_info, newdata, return_type="dataframe")

    contrast = X_new.iloc[0] - X_new.iloc[1]  # classical - hybrid
    t_result = model.t_test(contrast.values)

    # Sanity check: raw mean difference at the baseline cell should match
    # the contrast's point estimate, since the model is saturated.
    baseline_mask = (df[COL_NETWORK] == BASELINE_NETWORK) & (df[COL_USERS] == BASELINE_USERS)
    classical_mean = df.loc[baseline_mask & (df[COL_KEM] == classical_label), outcome].mean()
    hybrid_mean = df.loc[baseline_mask & (df[COL_KEM] == hybrid_label), outcome].mean()
    raw_diff = classical_mean - hybrid_mean

    return t_result, raw_diff, classical_label, hybrid_label


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("csv_path", help="Path to the master per-trial metrics CSV")
    parser.add_argument("--output", default="h1_results.txt", help="Path to write results (default: h1_results.txt)")
    args = parser.parse_args()

    df = prepare_dataframe(args.csv_path)

    output_lines = []
    for outcome in OUTCOME_COLS:
        model = fit_model(df, outcome)
        t_result, raw_diff, classical_label, hybrid_label = run_h1_test(model, df, outcome)

        contrast_estimate = t_result.effect[0]
        mismatch = abs(contrast_estimate - raw_diff)

        header = f"H1 test for {outcome} (baseline: {COL_NETWORK}={BASELINE_NETWORK}, {COL_USERS}={BASELINE_USERS})"
        print(f"\n{'=' * 70}\n{header}\n{'=' * 70}")
        print(t_result.summary())
        print(f"\nSanity check: contrast estimate = {contrast_estimate:.6f}, "
              f"raw ({classical_label} - {hybrid_label}) mean diff = {raw_diff:.6f}")
        if mismatch > 1e-6:
            print(f"  WARNING: mismatch of {mismatch:.6f} -- check newdata labels/levels before trusting this result.")
        else:
            print("  OK: contrast matches raw mean difference (saturated model check passed).")

        output_lines.append(f"{header}\n")
        output_lines.append(str(t_result.summary()))
        output_lines.append(f"\n\nSanity check: contrast estimate = {contrast_estimate:.6f}, "
                             f"raw mean diff = {raw_diff:.6f}, mismatch = {mismatch:.6f}\n\n")

    with open(args.output, "w") as f:
        f.writelines(output_lines)
    print(f"\nResults written to {args.output}")


if __name__ == "__main__":
    main()