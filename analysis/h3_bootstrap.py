#!/usr/bin/env python3
"""
h3_bootstrap.py

Implements the run-level bootstrap that replaces the original Model B
(stacked-regression) test for H3: does the hybrid-vs-classical latency
overhead (Delta = hybrid mean - classical mean) grow more at high
percentiles than at the median, as network impairment or concurrent load
increases?

WHY THIS EXISTS (see SAP addendum, "Revised S7.2 - H3"):
Delta_p50 and Delta_p95 for a given cell are computed from the same set
of runs, so they are positively correlated -- a run that lands on a
noisier slice of shared host contention (see the Infrastructure
Limitation on shared-hardware confound) tends to show elevated latency
at every percentile simultaneously. A method that treats Delta_p50 and
Delta_p95 as independent (plain non-overlapping CIs, or a stacked
regression whose cluster-robust SEs can't reliably recover this specific
covariance from only 3-21 clusters per cell) understates the precision
of a percentile-difference test and is therefore too CONSERVATIVE, not
too liberal. This bootstrap sidesteps naming that covariance at all:
resampling whole RUNS (not percentiles separately) automatically carries
a run's own p50, p90, and p95 together into every replicate, so whatever
correlation exists is preserved by construction.

WHAT THIS SCRIPT PRODUCES:
  A) Per-cell diagnostic bootstrap (descriptive; feeds the interaction
     plots, SAP S6.2): for each of the 12 (concurrent_users,
     network_condition) cells, the bootstrap distribution and 95% CI of
     (Delta_p95 - Delta_p50) and (Delta_p90 - Delta_p50) *within that
     cell alone*. Small-n cells (n<5) are flagged as unstable per SAP
     S11's robustness note.
  B) The 4 CONFIRMATORY tests specified in the SAP addendum's revised
     S8 item 5: whether the *growth* in hybrid overhead from B1 to B4
     (impairment), or from 10 to 100 users (load) -- each averaged with
     the SAME equal cell-weighting Model A uses, applied INSIDE every
     bootstrap draw -- is itself larger at p95 (or p90) than at p50.
     These 4 tests are meant to be Holm-adjusted jointly with Model A's
     12-test family; pass --model-a-csv to do that combination here.

Every bootstrap iteration resamples runs ONCE per (kem_group,
concurrent_users, network_condition) cell and reuses that same resampled
set to compute p50, p90, AND p95 together for that iteration -- this is
what preserves the within-run correlation across percentiles, rather
than resampling each percentile as if it were an independent draw.

Usage:
    python3 h3_bootstrap.py /path/to/master_with_phases.csv
    python3 h3_bootstrap.py /path/to/master_with_phases.csv --n-boot 10000 --seed 42
    python3 h3_bootstrap.py /path/to/master_with_phases.csv \\
        --model-a-csv /path/to/model_a_confirmatory_family_holm.csv

Requires: pandas, numpy, statsmodels.
"""

import argparse
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from statsmodels.stats.multitest import multipletests

ENDPOINTS = ["p50_latency_ms", "p90_latency_ms", "p95_latency_ms"]  # index 0,1,2 used throughout
KEM_LEVELS = ["classical", "hybrid"]
USER_LEVELS = [10, 50, 100]
NET_LEVELS = ["B1", "B2", "B3", "B4"]


def die(msg: str) -> None:
    print(f"ERROR: {msg}", file=sys.stderr)
    sys.exit(1)


def load_data(csv_path: Path) -> pd.DataFrame:
    df = pd.read_csv(csv_path)
    required = {"kem_group", "concurrent_users", "network_condition"} | set(ENDPOINTS)
    missing = required - set(df.columns)
    if missing:
        die(f"Input CSV is missing required column(s): {sorted(missing)}")
    return df


def build_cell_arrays(df: pd.DataFrame) -> dict:
    """
    Returns {(kem, users, net): ndarray of shape (n_runs, 3)}, columns
    [p50, p90, p95]. Keeping raw per-run numpy arrays (rather than
    re-filtering a DataFrame every iteration) is what makes thousands
    of bootstrap resamples fast.
    """
    cells = {}
    for kem in KEM_LEVELS:
        for users in USER_LEVELS:
            for net in NET_LEVELS:
                mask = (
                    (df["kem_group"] == kem)
                    & (df["concurrent_users"] == users)
                    & (df["network_condition"] == net)
                )
                sub = df.loc[mask, ENDPOINTS].to_numpy(dtype=float)
                if sub.shape[0] == 0:
                    print(f"WARNING: no runs found for kem={kem}, users={users}, net={net}")
                cells[(kem, users, net)] = sub
    return cells


def observed_cell_means(cells: dict) -> dict:
    """The real (non-resampled) per-cell means -- used for the point estimates."""
    return {k: v.mean(axis=0) for k, v in cells.items()}


def resampled_cell_means(cells: dict, rng: np.random.Generator) -> dict:
    """One bootstrap draw: resample every cell's runs with replacement, independently."""
    out = {}
    for k, arr in cells.items():
        n = arr.shape[0]
        idx = rng.integers(0, n, size=n)
        out[k] = arr[idx].mean(axis=0)
    return out


def compute_deltas_and_marginals(means: dict):
    """
    Shared by both the observed statistic and every bootstrap replicate,
    so the two code paths can't drift apart. Given per-cell means,
    returns:
      delta: {(users, net): array[p50,p90,p95]}  -- hybrid minus classical
      growth_impairment: array[p50,p90,p95]      -- equal-weighted B4-B1
      growth_load: array[p50,p90,p95]            -- equal-weighted u100-u10
    Equal weighting (not sample-size weighting) matches Model A, per the
    decision that REPS_PER_CELL was set by pilot power analysis to
    equalize precision across cells, not to equalize N.
    """
    delta = {}
    for users in USER_LEVELS:
        for net in NET_LEVELS:
            delta[(users, net)] = means[("hybrid", users, net)] - means[("classical", users, net)]

    b1_marg = np.mean([delta[(u, "B1")] for u in USER_LEVELS], axis=0)
    b4_marg = np.mean([delta[(u, "B4")] for u in USER_LEVELS], axis=0)
    growth_impairment = b4_marg - b1_marg

    u10_marg = np.mean([delta[(10, n)] for n in NET_LEVELS], axis=0)
    u100_marg = np.mean([delta[(100, n)] for n in NET_LEVELS], axis=0)
    growth_load = u100_marg - u10_marg

    return delta, growth_impairment, growth_load


def percentile_ci_and_p(draws: np.ndarray) -> tuple:
    """
    Empirical 95% CI via the percentile method, plus a two-sided
    bootstrap p-value for H0: statistic = 0.

    Uses the standard (count+1)/(n+1) continuity correction (Davison &
    Hinkley, 1997) rather than a raw proportion, so the p-value is never
    reported as exactly 0 just because zero bootstrap draws happened to
    fall on one side -- a raw-proportion p-value of 0.0000 is an
    artifact of n_boot, not evidence of certainty, and isn't defensible
    to report as-is.

    A bias-corrected (BCa) interval is a reasonable further robustness
    addition (SAP S11 already lists "bootstrap CIs" as a robustness
    check) but is not implemented here; the percentile method is used
    for simplicity and matches the addendum's specification.
    """
    lo, hi = np.percentile(draws, [2.5, 97.5])
    n = draws.shape[0]
    count_le0 = np.sum(draws <= 0)
    count_ge0 = np.sum(draws >= 0)
    prop_le0 = (count_le0 + 1) / (n + 1)
    prop_ge0 = (count_ge0 + 1) / (n + 1)
    p_value = min(1.0, 2 * min(prop_le0, prop_ge0))
    return float(lo), float(hi), float(p_value)


def run_bootstrap(cells: dict, n_boot: int, rng: np.random.Generator):
    """
    Runs n_boot iterations, returning:
      boot_delta: {(users,net): ndarray (n_boot,3)}
      boot_growth_impairment: ndarray (n_boot,3)
      boot_growth_load: ndarray (n_boot,3)
    """
    delta_keys = [(u, n) for u in USER_LEVELS for n in NET_LEVELS]
    boot_delta = {k: np.zeros((n_boot, 3)) for k in delta_keys}
    boot_growth_impairment = np.zeros((n_boot, 3))
    boot_growth_load = np.zeros((n_boot, 3))

    for b in range(n_boot):
        means_b = resampled_cell_means(cells, rng)
        delta_b, growth_imp_b, growth_load_b = compute_deltas_and_marginals(means_b)
        for k in delta_keys:
            boot_delta[k][b] = delta_b[k]
        boot_growth_impairment[b] = growth_imp_b
        boot_growth_load[b] = growth_load_b

    return boot_delta, boot_growth_impairment, boot_growth_load


def build_per_cell_diagnostics(obs_delta: dict, boot_delta: dict, cells: dict) -> pd.DataFrame:
    """Part A: per-cell (Delta_p95 - Delta_p50) and (Delta_p90 - Delta_p50) bootstrap CIs."""
    rows = []
    for (users, net), obs in obs_delta.items():
        n_hybrid = cells[("hybrid", users, net)].shape[0]
        n_classical = cells[("classical", users, net)].shape[0]
        min_n = min(n_hybrid, n_classical)

        obs_p95_p50 = obs[2] - obs[0]
        obs_p90_p50 = obs[1] - obs[0]
        boot_p95_p50 = boot_delta[(users, net)][:, 2] - boot_delta[(users, net)][:, 0]
        boot_p90_p50 = boot_delta[(users, net)][:, 1] - boot_delta[(users, net)][:, 0]

        lo95, hi95, p95_p = percentile_ci_and_p(boot_p95_p50)
        lo90, hi90, p90_p = percentile_ci_and_p(boot_p90_p50)

        rows.append({
            "concurrent_users": users, "network_condition": net,
            "n_hybrid": n_hybrid, "n_classical": n_classical,
            "unstable_small_n": min_n < 5,
            "obs_delta_p95_minus_p50": obs_p95_p50, "ci_low_p95_minus_p50": lo95,
            "ci_high_p95_minus_p50": hi95, "p_value_p95_minus_p50": p95_p,
            "obs_delta_p90_minus_p50": obs_p90_p50, "ci_low_p90_minus_p50": lo90,
            "ci_high_p90_minus_p50": hi90, "p_value_p90_minus_p50": p90_p,
        })
    return pd.DataFrame(rows).sort_values(["network_condition", "concurrent_users"])


def build_confirmatory_tests(obs_growth_imp, obs_growth_load, boot_growth_imp, boot_growth_load) -> pd.DataFrame:
    """Part B: the 4 confirmatory H3 difference-of-contrasts tests (SAP S8 item 5)."""
    specs = [
        ("H3-impairment", "p95_minus_p50", obs_growth_imp[2] - obs_growth_imp[0],
         boot_growth_imp[:, 2] - boot_growth_imp[:, 0]),
        ("H3-impairment", "p90_minus_p50", obs_growth_imp[1] - obs_growth_imp[0],
         boot_growth_imp[:, 1] - boot_growth_imp[:, 0]),
        ("H3-load", "p95_minus_p50", obs_growth_load[2] - obs_growth_load[0],
         boot_growth_load[:, 2] - boot_growth_load[:, 0]),
        ("H3-load", "p90_minus_p50", obs_growth_load[1] - obs_growth_load[0],
         boot_growth_load[:, 1] - boot_growth_load[:, 0]),
    ]
    rows = []
    for family, comparison, obs_stat, draws in specs:
        lo, hi, p = percentile_ci_and_p(draws)
        rows.append({
            "test": family, "percentile_comparison": comparison,
            "observed_statistic_ms": obs_stat, "ci_low": lo, "ci_high": hi, "p_value": p,
        })
    return pd.DataFrame(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("csv_path", type=str, help="Path to master_with_phases.csv")
    parser.add_argument("--n-boot", type=int, default=5000, help="Bootstrap iterations (default 5000)")
    parser.add_argument("--seed", type=int, default=42, help="RNG seed, for reproducibility")
    parser.add_argument("--output-dir", type=str, default=None)
    parser.add_argument("--model-a-csv", type=str, default=None,
                         help="Path to model_a_confirmatory_family_holm.csv from model_a_analysis.py. "
                              "If given, combines its 12 p-values with this script's 4 into one "
                              "16-test Holm-adjusted family, per the SAP addendum's revised S8.")
    args = parser.parse_args()

    csv_path = Path(args.csv_path).expanduser().resolve()
    if not csv_path.is_file():
        die(f"{csv_path} not found.")
    out_dir = Path(args.output_dir).expanduser().resolve() if args.output_dir else csv_path.parent
    out_dir.mkdir(parents=True, exist_ok=True)

    df = load_data(csv_path)
    cells = build_cell_arrays(df)

    small_cells = {k: v.shape[0] for k, v in cells.items() if v.shape[0] < 5}
    if small_cells:
        print("NOTE: the following cells have n<5 runs; their bootstrap distributions will be")
        print("visibly discrete/unstable (see SAP S11's 'drop n<5 and refit' robustness check):")
        for k, n in small_cells.items():
            print(f"    kem={k[0]:<10} users={k[1]:<4} net={k[2]}  n={n}")

    print(f"\nRunning {args.n_boot} bootstrap iterations (seed={args.seed})...")
    rng = np.random.default_rng(args.seed)

    obs_means = observed_cell_means(cells)
    obs_delta, obs_growth_imp, obs_growth_load = compute_deltas_and_marginals(obs_means)

    boot_delta, boot_growth_imp, boot_growth_load = run_bootstrap(cells, args.n_boot, rng)

    per_cell_df = build_per_cell_diagnostics(obs_delta, boot_delta, cells)
    confirmatory_df = build_confirmatory_tests(obs_growth_imp, obs_growth_load, boot_growth_imp, boot_growth_load)

    # -- combine with Model A's 12-test family for the full 16-test Holm family, if provided --
    if args.model_a_csv:
        model_a_path = Path(args.model_a_csv).expanduser().resolve()
        if not model_a_path.is_file():
            die(f"--model-a-csv path not found: {model_a_path}")
        model_a_df = pd.read_csv(model_a_path)
        if "p_value" not in model_a_df.columns:
            die(f"{model_a_path} has no 'p_value' column; expected model_a_analysis.py's output format.")
        combined = pd.concat([
            model_a_df[["endpoint", "test", "p_value"]].assign(source="model_a"),
            confirmatory_df.rename(columns={"percentile_comparison": "endpoint",
                                             "test": "test"})[["endpoint", "test", "p_value"]].assign(source="h3_bootstrap"),
        ], ignore_index=True)
        reject, p_holm, _, _ = multipletests(combined["p_value"].values, alpha=0.05, method="holm")
        combined["p_holm"] = p_holm
        combined["reject_at_0.05"] = reject
        combined.to_csv(out_dir / "sap_s8_full_confirmatory_family_holm.csv", index=False)
        print(f"\n=== Combined 16-test SAP S8 confirmatory family (Holm-adjusted) ===")
        print(combined.to_string(index=False))
    else:
        # Holm within just this script's 4 tests, clearly flagged as partial
        reject, p_holm, _, _ = multipletests(confirmatory_df["p_value"].values, alpha=0.05, method="holm")
        confirmatory_df["p_holm_within_these_4_only"] = p_holm
        confirmatory_df["reject_at_0.05"] = reject
        print(
            "\nNOTE: Holm correction below is applied within these 4 tests ONLY. "
            "Per the SAP addendum, these 4 tests belong in the SAME confirmatory family as "
            "Model A's 12 tests. Re-run with --model-a-csv pointing at "
            "model_a_confirmatory_family_holm.csv to get the correct joint 16-test Holm adjustment."
        )

    per_cell_df.to_csv(out_dir / "h3_bootstrap_per_cell_diagnostics.csv", index=False)
    confirmatory_df.to_csv(out_dir / "h3_bootstrap_confirmatory_tests.csv", index=False)

    print("\n=== H3 confirmatory tests (this script's 4 tests) ===")
    print(confirmatory_df.to_string(index=False))
    print("\n=== Per-cell diagnostics (first few rows) ===")
    print(per_cell_df.head(6).to_string(index=False))
    print(f"\nWrote outputs to {out_dir}:")
    print("  - h3_bootstrap_per_cell_diagnostics.csv")
    print("  - h3_bootstrap_confirmatory_tests.csv")
    if args.model_a_csv:
        print("  - sap_s8_full_confirmatory_family_holm.csv")


if __name__ == "__main__":
    main()