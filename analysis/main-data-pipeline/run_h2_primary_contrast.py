#!/usr/bin/env python3
"""
run_h2_primary_contrast.py

Tests H2 (primary claim): does the classical-vs-hybrid difference change
across network conditions (B1-B4)? Concretely, this computes 4 contrasts
-- classical minus hybrid, WITHIN each network condition, collapsed
(averaged) over the 3 concurrent_users levels -- and reports them as one
family of 4 tests with a multiple-comparison correction applied.

Why "collapsed over users" means an AVERAGE, not a single row:
H2 primary is about the KEM x Network relationship specifically, holding
Users out of the question entirely -- so, for a given network condition,
we want the model's estimate of "classical vs. hybrid, averaged equally
across the 10/50/100-user cells," not any one specific user level. This
mirrors emmeans' default behavior: an EQUALLY-WEIGHTED marginal mean
across the collapsed factor's levels, regardless of how many repetitions
each cell happens to have. (A *sample-size-weighted* average would answer
a subtly different question -- "what would I see if I just pooled all my
raw hybrid rows at this network condition together" -- which conflates
your design's cell structure with how many reps you happened to run per
cell. Equal weighting is what keeps this tied to the design, not the
data-collection process.)

Multiple comparisons: this is a family of 4 pre-planned tests (one per
network condition), so a Holm-Bonferroni correction is applied by
default -- it controls the family-wise error rate like plain Bonferroni,
but is uniformly more powerful. See --correction to change this.

Usage:
    python3 run_h2_primary_contrast.py trial_metrics.csv
    python3 run_h2_primary_contrast.py trial_metrics.csv --correction bonferroni
    python3 run_h2_primary_contrast.py trial_metrics.csv --output h2_primary_results.txt
"""

import argparse
import sys

import numpy as np
import pandas as pd
import patsy
import statsmodels.formula.api as smf
from statsmodels.stats.multitest import multipletests

# -- COLUMN MAPPING (matches run_anova.py / run_h1_contrast.py) ----------
COL_KEM     = "kem_group"
COL_USERS   = "concurrent_users"
COL_NETWORK = "network_condition"
COL_REP     = "repetition"
OUTCOME_COLS = ["p50_latency_ms", "p90_latency_ms", "p95_latency_ms"]

VALID_NETWORK_LABELS = ["B1", "B2", "B3", "B4"]


def prepare_dataframe(csv_path: str) -> pd.DataFrame:
    df = pd.read_csv(csv_path)

    required = [COL_KEM, COL_USERS, COL_NETWORK, COL_REP] + OUTCOME_COLS
    missing = [c for c in required if c not in df.columns]
    if missing:
        sys.exit(f"ERROR: CSV is missing expected column(s): {missing}")

    bad_labels = set(df[COL_NETWORK].unique()) - set(VALID_NETWORK_LABELS)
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


def build_h2_primary_contrast_matrix(model, df: pd.DataFrame, users_levels: list) -> np.ndarray:
    """
    Returns a (4, n_params) matrix. Row i is the contrast vector for
    network condition VALID_NETWORK_LABELS[i]: the equally-weighted
    average of (classical - hybrid) design-matrix rows across all 3
    user levels, at that one network condition.
    """
    design_info = model.model.data.orig_exog.design_info

    kem_levels = df[COL_KEM].cat.categories.tolist()
    classical_label = next((l for l in kem_levels if "class" in l.lower()), kem_levels[0])
    hybrid_label = next((l for l in kem_levels if l != classical_label), kem_levels[1])

    contrast_rows = []
    for network in VALID_NETWORK_LABELS:
        # 6 rows: classical/hybrid crossed with all 3 user levels, at this network condition
        newdata = pd.DataFrame({
            COL_KEM: [classical_label] * len(users_levels) + [hybrid_label] * len(users_levels),
            COL_NETWORK: [network] * (2 * len(users_levels)),
            COL_USERS: users_levels + users_levels,
        })
        X_new = patsy.dmatrix(design_info, newdata, return_type="dataframe")

        classical_avg = X_new.iloc[:len(users_levels)].mean(axis=0)
        hybrid_avg = X_new.iloc[len(users_levels):].mean(axis=0)
        contrast_rows.append((classical_avg - hybrid_avg).values)

    return np.array(contrast_rows), classical_label, hybrid_label


def compute_raw_sanity_diffs(df: pd.DataFrame, outcome: str, users_levels: list,
                              classical_label: str, hybrid_label: str) -> list:
    """
    For each network condition, computes the equally-weighted average of
    per-(kem, network, users)-cell means, for classical and hybrid
    separately, and returns their difference. Should match the model
    contrast's point estimate exactly, since the model is saturated.
    """
    raw_diffs = []
    for network in VALID_NETWORK_LABELS:
        classical_cell_means = [
            df[(df[COL_KEM] == classical_label) & (df[COL_NETWORK] == network) & (df[COL_USERS] == u)][outcome].mean()
            for u in users_levels
        ]
        hybrid_cell_means = [
            df[(df[COL_KEM] == hybrid_label) & (df[COL_NETWORK] == network) & (df[COL_USERS] == u)][outcome].mean()
            for u in users_levels
        ]
        raw_diffs.append(np.mean(classical_cell_means) - np.mean(hybrid_cell_means))
    return raw_diffs


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("csv_path", help="Path to the master per-trial metrics CSV")
    parser.add_argument("--correction", default="holm",
                         choices=["holm", "bonferroni", "fdr_bh"],
                         help="Multiple-comparison correction across the 4 network conditions (default: holm)")
    parser.add_argument("--output", default="h2_primary_results.txt", help="Path to write results")
    args = parser.parse_args()

    df = prepare_dataframe(args.csv_path)
    users_levels = df[COL_USERS].cat.categories.tolist()

    output_lines = []
    for outcome in OUTCOME_COLS:
        model = fit_model(df, outcome)
        contrast_matrix, classical_label, hybrid_label = build_h2_primary_contrast_matrix(model, df, users_levels)
        t_result = model.t_test(contrast_matrix)

        raw_diffs = compute_raw_sanity_diffs(df, outcome, users_levels, classical_label, hybrid_label)
        estimates = np.asarray(t_result.effect).ravel()
        raw_pvalues = np.asarray(t_result.pvalue).ravel()

        reject, adj_pvalues, _, _ = multipletests(raw_pvalues, method=args.correction)

        header = f"H2 primary contrast for {outcome} ({classical_label} - {hybrid_label}, collapsed over {COL_USERS})"
        print(f"\n{'=' * 78}\n{header}\n{'=' * 78}")
        print(f"{'network':<10}{'estimate':>12}{'raw_p':>14}{'adj_p (' + args.correction + ')':>20}{'significant':>14}")

        output_lines.append(f"{header}\n")
        output_lines.append(f"{'network':<10}{'estimate':>12}{'raw_p':>14}{'adj_p (' + args.correction + ')':>20}{'significant':>14}\n")

        for i, network in enumerate(VALID_NETWORK_LABELS):
            mismatch = abs(estimates[i] - raw_diffs[i])
            line = f"{network:<10}{estimates[i]:>12.4f}{raw_pvalues[i]:>14.6e}{adj_pvalues[i]:>20.6e}{str(bool(reject[i])):>14}"
            print(line)
            output_lines.append(line + "\n")
            if mismatch > 1e-6:
                warn = f"  WARNING: {network} estimate does not match raw equally-weighted mean diff (mismatch={mismatch:.6f})"
                print(warn)
                output_lines.append(warn + "\n")

        output_lines.append("\n")

    with open(args.output, "w") as f:
        f.writelines(output_lines)
    print(f"\nResults written to {args.output}")


if __name__ == "__main__":
    main()