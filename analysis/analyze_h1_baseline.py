#!/usr/bin/env python3
"""
analyze_h1_baseline.py

Confirmatory test for H1: at the baseline treatment condition (network=B1,
concurrent_users=10), does hybrid TLS 1.3 avoid "substantial" throughput/
latency degradation relative to classical TLS?

Per the study's methods, "substantial" is operationalized per-metric as a
practical-equivalence margin of 10% of the classical group's mean for that
metric. For each of p50/p90/p95 latency, this script:

  1. Loads and validates the 20-trial baseline CSV (10 classical + 10 hybrid).
  2. Computes descriptive statistics (n, mean, sample SD) per group.
  3. Runs Welch's t-test (unequal-variance difference test) as the
     conventional significance check.
  4. Computes a variance-averaged (Welch-consistent) Cohen's d effect size.
  5. Runs a TOST equivalence test with a per-metric margin of 10% of the
     classical mean, to directly test the practical-equivalence claim in H1.
  6. Writes a per-metric results table to CSV.
  7. Prints a plain-language summary.

All significance thresholds use a Bonferroni-corrected alpha of 0.05 / 3
(three metrics tested), since these are treated as three independent
confirmatory tests, not one.

Usage:
    python3 analyze_h1_baseline.py /path/to/baseline_trials.csv
    python3 analyze_h1_baseline.py /path/to/baseline_trials.csv --output /path/to/results.csv
"""

import argparse
import sys
from pathlib import Path

import pandas as pd
from scipy import stats
from statsmodels.stats.weightstats import ttost_ind

METRICS = ["p50_latency_ms", "p90_latency_ms", "p95_latency_ms"]
EXPECTED_N_PER_GROUP = 10
EQUIVALENCE_MARGIN_FRACTION = 0.10  # 10% of classical mean, per metric
N_METRICS = len(METRICS)
ALPHA_FAMILYWISE = 0.05
ALPHA_CORRECTED = ALPHA_FAMILYWISE / N_METRICS  # Bonferroni, applied to both
                                                 # the Welch's t-tests and the
                                                 # one-sided tests inside TOST


def die(msg: str) -> None:
    print(f"ERROR: {msg}", file=sys.stderr)
    sys.exit(1)


def load_and_validate(csv_path: Path) -> pd.DataFrame:
    """
    Loads the baseline trials CSV and checks the assumptions this analysis
    depends on, rather than silently proceeding if they don't hold:
      - required columns are present
      - exactly EXPECTED_N_PER_GROUP rows per kem_group
      - no missing values in the metric columns
      - every row is actually the baseline condition (network=B1, users=10)
    """
    print(f"[1/6] Loading {csv_path}")
    if not csv_path.is_file():
        die(f"{csv_path} not found.")

    df = pd.read_csv(csv_path)

    required_cols = {"kem_group", "network_condition", "concurrent_users"} | set(METRICS)
    missing_cols = required_cols - set(df.columns)
    if missing_cols:
        die(f"CSV is missing required column(s): {sorted(missing_cols)}")

    if df[METRICS].isna().any().any():
        bad_rows = df[df[METRICS].isna().any(axis=1)]
        die(f"Missing latency values found in {len(bad_rows)} row(s). "
            f"Fix or drop these before analysis.")

    off_condition = df[(df["network_condition"] != "B1") | (df["concurrent_users"] != 10)]
    if not off_condition.empty:
        die(f"{len(off_condition)} row(s) are not at the baseline condition "
            f"(network_condition=B1, concurrent_users=10). This script only "
            f"analyzes the baseline cell -- check the input file.")

    counts = df["kem_group"].value_counts()
    for group in ("classical", "hybrid"):
        n = counts.get(group, 0)
        if n != EXPECTED_N_PER_GROUP:
            die(f"Expected {EXPECTED_N_PER_GROUP} '{group}' rows, found {n}. "
                f"Check the input file before proceeding.")

    print(f"    OK: {counts.get('classical', 0)} classical, "
          f"{counts.get('hybrid', 0)} hybrid rows at baseline condition.")
    return df


def welch_adjusted_cohens_d(mean_a: float, mean_b: float, sd_a: float, sd_b: float) -> float:
    """
    Cohen's d using a variance-averaged (unweighted) denominator rather than
    the standard n-weighted pooled SD. Chosen for consistency with Welch's
    t-test, which does not assume equal group variances. With equal group
    sizes (as here, n=10 and n=10) this is numerically identical to the
    pooled-SD formula, but is reported this way to match the equal-variance
    assumption we already rejected by using Welch's test.
    """
    pooled_avg_sd = ((sd_a ** 2 + sd_b ** 2) / 2) ** 0.5
    return (mean_a - mean_b) / pooled_avg_sd


def analyze_metric(df: pd.DataFrame, metric: str) -> dict:
    classical = df.loc[df["kem_group"] == "classical", metric]
    hybrid = df.loc[df["kem_group"] == "hybrid", metric]

    n_classical, n_hybrid = len(classical), len(hybrid)
    mean_classical, mean_hybrid = classical.mean(), hybrid.mean()
    sd_classical, sd_hybrid = classical.std(ddof=1), hybrid.std(ddof=1)

    # -- Welch's t-test (difference test) --
    welch_t, welch_p = stats.ttest_ind(hybrid, classical, equal_var=False)
    welch_df = _welch_satterthwaite_df(sd_classical, n_classical, sd_hybrid, n_hybrid)

    # -- Effect size --
    cohens_d = welch_adjusted_cohens_d(mean_hybrid, mean_classical, sd_hybrid, sd_classical)

    # -- TOST equivalence test --
    # Margin is +/-10% of the CLASSICAL mean for this metric.
    theta = EQUIVALENCE_MARGIN_FRACTION * mean_classical
    # ttost_ind tests H0: mean_diff <= low OR mean_diff >= upp, against
    # H1 (equivalence): low < mean_diff < upp. Returns the overall p-value
    # (max of the two one-sided p-values) and each one-sided test's result.
    # ttost_ind does not take an alpha argument itself -- it returns the raw
    # TOST p-value, which we compare against ALPHA_CORRECTED ourselves below.
    tost_p, (t_lower, p_lower, df_lower), (t_upper, p_upper, df_upper) = ttost_ind(
        hybrid, classical,
        low=-theta, upp=theta,
        usevar="unequal",  # Welch-style, consistent with the t-test above
    )
    equivalence_established = tost_p < ALPHA_CORRECTED

    return {
        "metric": metric,
        "n_classical": n_classical,
        "n_hybrid": n_hybrid,
        "mean_classical": mean_classical,
        "mean_hybrid": mean_hybrid,
        "sd_classical": sd_classical,
        "sd_hybrid": sd_hybrid,
        "welch_t": welch_t,
        "welch_df": welch_df,
        "welch_p": welch_p,
        "welch_significant": welch_p < ALPHA_CORRECTED,
        "cohens_d": cohens_d,
        "theta_ms": theta,
        "tost_p": tost_p,
        "tost_p_lower": p_lower,
        "tost_p_upper": p_upper,
        "equivalence_established": equivalence_established,
    }


def _welch_satterthwaite_df(sd_a: float, n_a: int, sd_b: float, n_b: int) -> float:
    """Welch-Satterthwaite approximate degrees of freedom, for reporting alongside t/p."""
    se_a2 = (sd_a ** 2) / n_a
    se_b2 = (sd_b ** 2) / n_b
    return (se_a2 + se_b2) ** 2 / ((se_a2 ** 2) / (n_a - 1) + (se_b2 ** 2) / (n_b - 1))


def print_summary(results: list) -> None:
    print("\n" + "=" * 70)
    print("H1 BASELINE ANALYSIS SUMMARY  (alpha_corrected = "
          f"{ALPHA_CORRECTED:.4f}, Bonferroni over {N_METRICS} metrics)")
    print("=" * 70)
    for r in results:
        print(f"\n{r['metric']}:")
        print(f"  classical: mean={r['mean_classical']:.4f} ms, sd={r['sd_classical']:.4f} ms (n={r['n_classical']})")
        print(f"  hybrid:    mean={r['mean_hybrid']:.4f} ms, sd={r['sd_hybrid']:.4f} ms (n={r['n_hybrid']})")
        print(f"  Welch's t-test: t={r['welch_t']:.3f}, df={r['welch_df']:.2f}, p={r['welch_p']:.4f} "
              f"-> {'SIGNIFICANT difference detected' if r['welch_significant'] else 'no significant difference detected'}")
        print(f"  Effect size (Welch-adjusted Cohen's d): {r['cohens_d']:.3f}")
        print(f"  Equivalence margin (+/-10% of classical mean): +/-{r['theta_ms']:.4f} ms")
        print(f"  TOST: p={r['tost_p']:.4f} -> "
              f"{'EQUIVALENCE ESTABLISHED (hybrid within margin of classical)' if r['equivalence_established'] else 'equivalence NOT established (inconclusive or outside margin)'}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("csv_path", type=str, help="Path to the 20-trial baseline CSV")
    parser.add_argument("--output", type=str, default=None,
                         help="Output results CSV path (default: <csv_path>_h1_results.csv)")
    args = parser.parse_args()

    csv_path = Path(args.csv_path).expanduser().resolve()
    df = load_and_validate(csv_path)

    print("[2/6] Computing descriptive statistics per metric/group...")
    print("[3/6] Running Welch's t-tests...")
    print("[4/6] Computing effect sizes...")
    print("[5/6] Running TOST equivalence tests...")
    results = [analyze_metric(df, metric) for metric in METRICS]

    output_path = (Path(args.output).expanduser().resolve() if args.output
                   else csv_path.with_name(csv_path.stem + "_h1_results.csv"))
    print(f"[6/6] Writing results table to {output_path}")
    pd.DataFrame(results).to_csv(output_path, index=False)

    print_summary(results)
    print(f"\nFull results table written to {output_path}")


if __name__ == "__main__":
    main()
