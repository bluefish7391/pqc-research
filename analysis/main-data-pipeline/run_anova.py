#!/usr/bin/env python3
"""
run_anova.py

Runs a three-way ANOVA (Type III sums of squares) on per-trial P50/P90/P95
latency, for the 2 (KEM) x 4 (Network Condition) x 3 (Concurrent Users)
full factorial design.

Input CSV is one row per trial, matching the master CSV's actual header:
    cell_name, kem_group, concurrent_users, network_condition, repetition,
    p50_latency_ms, p90_latency_ms, p95_latency_ms, handshake_count

network_condition already arrives as the B1-B4 label directly (not raw
rtt/loss values), so no reconstruction from rtt+loss is needed here -- that
was only a concern for an earlier CSV design that stored rtt and loss as
separate raw columns. If a future version of the pipeline ever reintroduces
rtt/loss as separate numeric columns, do NOT enter them as two separate
factors in the model: each of the 4 network levels is a fixed pairing of one
rtt value and one loss value, so rtt and loss would be perfectly collinear
and Type III SS for either term would be undefined or unstable. Collapse
them back into one categorical network_condition factor first.

Usage:
    python3 run_anova.py trial_metrics.csv
    python3 run_anova.py trial_metrics.csv --output anova_results.txt
"""

import argparse
import sys

import pandas as pd
import statsmodels.api as sm
import statsmodels.formula.api as smf

# -- COLUMN MAPPING --------------------------------------------------------
# Adjust these if your CSV's actual column names change later.
COL_KEM     = "kem_group"
COL_USERS   = "concurrent_users"
COL_NETWORK = "network_condition"
COL_REP     = "repetition"
OUTCOME_COLS = ["p50_latency_ms", "p90_latency_ms", "p95_latency_ms"]

VALID_NETWORK_LABELS = {"B1", "B2", "B3", "B4"}


def prepare_dataframe(csv_path: str) -> pd.DataFrame:
    df = pd.read_csv(csv_path)

    required = [COL_KEM, COL_USERS, COL_NETWORK, COL_REP] + OUTCOME_COLS
    missing = [c for c in required if c not in df.columns]
    if missing:
        sys.exit(f"ERROR: CSV is missing expected column(s): {missing}")

    # Sanity check network_condition instead of reconstructing it -- the CSV
    # already provides B1-B4 directly, but we still verify no unexpected
    # label slipped in (e.g. a typo, or a leftover raw rtt/loss value from
    # an older extraction run) before it silently becomes its own factor
    # level in the model.
    bad_labels = set(df[COL_NETWORK].unique()) - VALID_NETWORK_LABELS
    if bad_labels:
        sys.exit(
            f"ERROR: unexpected network_condition label(s) found: {bad_labels}. "
            f"Expected only {VALID_NETWORK_LABELS}."
        )

    # kem_group, network_condition, and concurrent_users are all discrete
    # factors with a fixed, small number of design-specified levels -- NOT
    # continuous numeric predictors. Casting concurrent_users to a category
    # is the one to remember: 10/50/100 look like numbers, but treating
    # them as continuous would fit a straight-line trend across user counts
    # instead of estimating three independent level means, which is not
    # what the factorial design or the ANOVA calls for.
    for col in [COL_KEM, COL_NETWORK, COL_USERS]:
        df[col] = df[col].astype("category")

    return df


def run_anova_for_outcome(df: pd.DataFrame, outcome: str):
    """
    Fits kem_group * network_condition * concurrent_users on `outcome`
    using sum-to-zero (deviation) contrasts -- required for Type III SS to
    give results that don't depend on an arbitrary choice of reference
    level -- and returns the Type III ANOVA table plus the fitted model.
    """
    formula = (
        f"Q('{outcome}') ~ C({COL_KEM}, Sum) * C({COL_NETWORK}, Sum) * C({COL_USERS}, Sum)"
    )
    model = smf.ols(formula, data=df).fit()
    anova_table = sm.stats.anova_lm(model, typ=3)
    return anova_table, model


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("csv_path", help="Path to the master per-trial metrics CSV")
    parser.add_argument("--output", default=None, help="Optional path to write results as text")
    args = parser.parse_args()

    pd.set_option("display.max_columns", None)
    pd.set_option("display.width", 140)

    df = prepare_dataframe(args.csv_path)

    print(f"Loaded {len(df)} trial(s).")
    print(f"Cell sizes (repetitions per {COL_KEM} x {COL_NETWORK} x {COL_USERS} cell):")
    cell_counts = df.groupby([COL_KEM, COL_NETWORK, COL_USERS], observed=True).size()
    print(cell_counts.to_string())
    print()

    output_lines = []
    for outcome in OUTCOME_COLS:
        print(f"\n{'=' * 70}\nType III ANOVA for {outcome}\n{'=' * 70}")
        table, model = run_anova_for_outcome(df, outcome)
        print(table)

        output_lines.append(f"Type III ANOVA for {outcome}\n")
        output_lines.append(table.to_string())
        output_lines.append("\n\n")

    if args.output:
        with open(args.output, "w") as f:
            f.writelines(output_lines)
        print(f"\nResults written to {args.output}")


if __name__ == "__main__":
    main()