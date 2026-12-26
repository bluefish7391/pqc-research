#!/usr/bin/env python3
"""
model_a_analysis.py

Implements Model A (SAP section 7.1 / 7.2) for the H1/H2 confirmatory
tests: hybrid-vs-classical TLS overhead as a function of network
impairment and concurrent load.

For each of the three primary endpoints (p50, p90, p95 latency):
  1. Fits a run-level, fully saturated 2x3x4 factorial OLS model
     (KEM x Load x Network, with all interactions) using HC3
     (heteroscedasticity-robust) standard errors, per SAP 7.1.
     A saturated model with HC3 SEs handles the design's unequal
     replication correctly: the point estimate for each of the 24
     cells equals that cell's own raw sample mean regardless of how
     many runs it has, while HC3 lets each cell contribute its own
     residual variance to every downstream test, rather than pooling
     across cells as ordinary homoscedastic ANOVA would.
  2. Runs robust Wald tests on each model term (SAP 7.1's requirement
     to avoid Type I sequential ANOVA under imbalance), giving the
     KEM x Net and KEM x Load interaction tests.
  3. Builds the 24 model-implied cell means and validates them against
     raw cell means as a sanity check (they should match to numerical
     precision for a saturated model).
  4. Computes the equal-weighted marginal contrasts specified in SAP
     7.2 / 12: the B4-vs-B1 impairment contrast (averaged equally
     across the three load levels) and the 100-vs-10 load contrast
     (averaged equally across the four network levels), plus their
     per-stratum breakdowns for the interaction plots.
  5. Collects the SAP 8 confirmatory family (12 tests: KEM x Net and
     KEM x Load interaction tests, and the two marginal contrasts,
     each across p50/p90/p95) and applies a Holm correction.

Equal weighting (not sample-size weighting) is used for every marginal
contrast, per the decision that REPS_PER_CELL was set by a pilot power
analysis to equalize precision across cells, not to equalize N -- so
weighting contrasts by cell sample size would double-count that
correction.

Usage:
    python3 model_a_analysis.py /path/to/master_with_phases.csv
    python3 model_a_analysis.py /path/to/master_with_phases.csv --output-dir /path/to/out

Requires: pandas, numpy, statsmodels, patsy.
"""

import argparse
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import patsy
import statsmodels.formula.api as smf
from statsmodels.stats.multitest import multipletests

ENDPOINTS = ["p50_latency_ms", "p90_latency_ms", "p95_latency_ms"]
KEM_LEVELS = ["classical", "hybrid"]          # classical = reference
USER_LEVELS = [10, 50, 100]                    # 10 = reference
NET_LEVELS = ["B1", "B2", "B3", "B4"]          # B1 = reference


def die(msg: str) -> None:
    print(f"ERROR: {msg}", file=sys.stderr)
    sys.exit(1)


def load_and_validate(csv_path: Path) -> pd.DataFrame:
    df = pd.read_csv(csv_path)

    required_cols = {"kem_group", "concurrent_users", "network_condition"} | set(ENDPOINTS)
    missing = required_cols - set(df.columns)
    if missing:
        die(f"Input CSV is missing required column(s): {sorted(missing)}")

    # Per SAP 5.4: confirm every row reflects a complete analysis window.
    # handshake_count reflects the post-warmup/cooldown filtered window
    # (target 15,000 raw handshakes -> >=10,000 valid in-window), not the
    # raw TARGET_HANDSHAKES value itself.
    if "handshake_count" in df.columns:
        bad = df[df["handshake_count"] < 10000]
        if not bad.empty:
            print(
                f"WARNING: {len(bad)} row(s) have handshake_count < 10000 "
                f"(analysis window incomplete). Per SAP 5.4, these should be "
                f"excluded from end-to-end latency models and documented. "
                f"Row cell_names: {bad['cell_name'].tolist() if 'cell_name' in bad else bad.index.tolist()}"
            )

    unexpected_kem = set(df["kem_group"].unique()) - set(KEM_LEVELS)
    unexpected_users = set(df["concurrent_users"].unique()) - set(USER_LEVELS)
    unexpected_net = set(df["network_condition"].unique()) - set(NET_LEVELS)
    if unexpected_kem or unexpected_users or unexpected_net:
        die(
            f"Unexpected factor levels found - kem:{unexpected_kem} "
            f"users:{unexpected_users} net:{unexpected_net}"
        )

    df["kem_group"] = pd.Categorical(df["kem_group"], categories=KEM_LEVELS)
    df["concurrent_users"] = pd.Categorical(df["concurrent_users"], categories=USER_LEVELS, ordered=True)
    df["network_condition"] = pd.Categorical(df["network_condition"], categories=NET_LEVELS, ordered=True)

    cell_sizes = df.groupby(["kem_group", "concurrent_users", "network_condition"], observed=True).size()
    if len(cell_sizes) != 24:
        print(
            f"WARNING: expected 24 design cells, found {len(cell_sizes)}. "
            f"Missing combinations will be silently absent from every contrast below."
        )
    return df


def fit_model(df: pd.DataFrame, endpoint: str):
    formula = (
        f"{endpoint} ~ "
        f"C(kem_group, Treatment('classical')) * "
        f"C(concurrent_users, Treatment(10)) * "
        f"C(network_condition, Treatment('B1'))"
    )
    return smf.ols(formula, data=df).fit(cov_type="HC3")


def robust_term_tests(model, endpoint: str) -> pd.DataFrame:
    """
    Robust (HC3) joint Wald test for every term in the formula.
    Column names from wald_test_terms() have changed across statsmodels
    versions ('chi2'/'P>chi2' in older releases, 'statistic'/'pvalue' in
    newer ones); normalize to 'statistic'/'pvalue' here so the rest of
    the script doesn't need to know which version produced them.
    """
    wt = model.wald_test_terms()
    out = wt.table.reset_index().rename(columns={"index": "term"})
    rename_map = {"chi2": "statistic", "P>chi2": "pvalue", "F": "statistic", "P>F": "pvalue"}
    out = out.rename(columns={k: v for k, v in rename_map.items() if k in out.columns})
    if "pvalue" not in out.columns:
        die(f"Could not find a p-value column in wald_test_terms() output; got columns {out.columns.tolist()}")
    out.insert(0, "endpoint", endpoint)
    return out


def build_cell_grid_and_design(model) -> tuple[pd.DataFrame, pd.DataFrame]:
    """
    Builds the 24-row (kem x users x net) grid and its corresponding
    design-matrix rows, using the fitted model's own patsy design_info
    so the encoding exactly matches the fitted parameters.
    """
    grid = pd.DataFrame(
        [(k, u, n) for k in KEM_LEVELS for u in USER_LEVELS for n in NET_LEVELS],
        columns=["kem_group", "concurrent_users", "network_condition"],
    )
    grid["kem_group"] = pd.Categorical(grid["kem_group"], categories=KEM_LEVELS)
    grid["concurrent_users"] = pd.Categorical(grid["concurrent_users"], categories=USER_LEVELS, ordered=True)
    grid["network_condition"] = pd.Categorical(grid["network_condition"], categories=NET_LEVELS, ordered=True)

    design_info = model.model.data.orig_exog.design_info
    X_grid = patsy.dmatrix(design_info, grid, return_type="dataframe")
    return grid, X_grid


def validate_against_raw_means(df: pd.DataFrame, grid: pd.DataFrame, X_grid: pd.DataFrame, model, endpoint: str) -> None:
    """Sanity check: saturated-model cell means must equal raw cell means."""
    pred = X_grid.values @ model.params.values
    raw = (
        df.groupby(["kem_group", "concurrent_users", "network_condition"], observed=True)[endpoint]
        .mean()
        .reset_index()
        .rename(columns={endpoint: "raw_mean"})
    )
    check = grid.copy()
    check["model_mean"] = pred
    check = check.merge(raw, on=["kem_group", "concurrent_users", "network_condition"], how="left")
    max_diff = (check["model_mean"] - check["raw_mean"]).abs().max()
    if max_diff > 1e-6:
        print(f"WARNING [{endpoint}]: model cell means diverge from raw cell means by up to {max_diff:.6g}")


def per_cell_delta_vectors(grid: pd.DataFrame, X_grid: pd.DataFrame) -> tuple[pd.DataFrame, np.ndarray]:
    """
    Returns (index_df, delta_matrix) where delta_matrix has one row per
    (users, net) cell = the contrast vector (hybrid design row - classical
    design row) for that cell, i.e. Delta_{j,k} in coefficient space.
    """
    hybrid_mask = (grid["kem_group"] == "hybrid").values
    classical_mask = (grid["kem_group"] == "classical").values

    idx = grid.loc[hybrid_mask, ["concurrent_users", "network_condition"]].reset_index(drop=True)
    delta = X_grid.values[hybrid_mask] - X_grid.values[classical_mask]
    return idx, delta


def contrast_row(model, vec: np.ndarray) -> dict:
    """
    Runs model.t_test on a single contrast vector and pulls out scalars.
    tt.sd and tt.conf_int() come back as 2D (1x1 / 1x2) arrays even for a
    single contrast, so they're flattened explicitly rather than assumed
    to already be 1D like tt.effect is.
    """
    tt = model.t_test(vec)
    ci = np.asarray(tt.conf_int()).flatten()
    return {
        "estimate": float(np.asarray(tt.effect).flatten()[0]),
        "se": float(np.asarray(tt.sd).flatten()[0]),
        "ci_low": float(ci[0]),
        "ci_high": float(ci[1]),
        "p_value": float(np.asarray(tt.pvalue).flatten()[0]),
    }


def compute_contrasts_for_endpoint(model, endpoint: str, idx: pd.DataFrame, delta: np.ndarray) -> dict:
    """
    Returns per-cell deltas, per-stratum breakdowns, and the two
    equal-weighted marginal contrasts (B4-B1, 100-10) for one endpoint.
    """
    results = {}

    # -- per-cell Delta (all 12 load x net cells; supporting output) --
    per_cell_rows = []
    for i, row in idx.iterrows():
        r = contrast_row(model, delta[i])
        r.update({"endpoint": endpoint, "concurrent_users": row["concurrent_users"],
                   "network_condition": row["network_condition"]})
        per_cell_rows.append(r)
    results["per_cell"] = pd.DataFrame(per_cell_rows)

    # -- H1: B4 - B1, per load stratum, and equal-weighted marginal --
    b1_by_user = {u: delta[(idx["concurrent_users"] == u) & (idx["network_condition"] == "B1")][0] for u in USER_LEVELS}
    b4_by_user = {u: delta[(idx["concurrent_users"] == u) & (idx["network_condition"] == "B4")][0] for u in USER_LEVELS}

    h1_rows = []
    for u in USER_LEVELS:
        r = contrast_row(model, b4_by_user[u] - b1_by_user[u])
        r.update({"endpoint": endpoint, "stratum": f"users={u}", "contrast": "B4-B1"})
        h1_rows.append(r)
    b1_marginal = np.mean([b1_by_user[u] for u in USER_LEVELS], axis=0)
    b4_marginal = np.mean([b4_by_user[u] for u in USER_LEVELS], axis=0)
    r = contrast_row(model, b4_marginal - b1_marginal)
    r.update({"endpoint": endpoint, "stratum": "marginal (equal-weighted over load)", "contrast": "B4-B1"})
    h1_rows.append(r)
    results["h1_contrasts"] = pd.DataFrame(h1_rows)
    results["h1_marginal_vec"] = b4_marginal - b1_marginal  # kept for the confirmatory table

    # -- H2: 100 - 10, per network stratum, and equal-weighted marginal --
    u10_by_net = {n: delta[(idx["concurrent_users"] == 10) & (idx["network_condition"] == n)][0] for n in NET_LEVELS}
    u100_by_net = {n: delta[(idx["concurrent_users"] == 100) & (idx["network_condition"] == n)][0] for n in NET_LEVELS}

    h2_rows = []
    for n in NET_LEVELS:
        r = contrast_row(model, u100_by_net[n] - u10_by_net[n])
        r.update({"endpoint": endpoint, "stratum": f"net={n}", "contrast": "u100-u10"})
        h2_rows.append(r)
    u10_marginal = np.mean([u10_by_net[n] for n in NET_LEVELS], axis=0)
    u100_marginal = np.mean([u100_by_net[n] for n in NET_LEVELS], axis=0)
    r = contrast_row(model, u100_marginal - u10_marginal)
    r.update({"endpoint": endpoint, "stratum": "marginal (equal-weighted over net)", "contrast": "u100-u10"})
    h2_rows.append(r)
    results["h2_contrasts"] = pd.DataFrame(h2_rows)
    results["h2_marginal_vec"] = u100_marginal - u10_marginal

    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("csv_path", type=str, help="Path to master_with_phases.csv")
    parser.add_argument("--output-dir", type=str, default=None,
                         help="Directory to write output CSVs (default: alongside the input file)")
    args = parser.parse_args()

    csv_path = Path(args.csv_path).expanduser().resolve()
    if not csv_path.is_file():
        die(f"{csv_path} not found.")
    out_dir = Path(args.output_dir).expanduser().resolve() if args.output_dir else csv_path.parent
    out_dir.mkdir(parents=True, exist_ok=True)

    df = load_and_validate(csv_path)

    all_term_tests = []
    all_per_cell = []
    all_h1 = []
    all_h2 = []
    confirmatory_family = []  # rows going into the Holm-adjusted family (SAP 8, items 1-4)

    for endpoint in ENDPOINTS:
        print(f"\n=== Fitting model for {endpoint} ===")
        model = fit_model(df, endpoint)

        term_tests = robust_term_tests(model, endpoint)
        all_term_tests.append(term_tests)

        # SAP 8 items 1-2: interaction terms
        for term_key, label in [
            ("C(kem_group, Treatment('classical')):C(network_condition, Treatment('B1'))", "KEM x Net"),
            ("C(kem_group, Treatment('classical')):C(concurrent_users, Treatment(10))", "KEM x Load"),
        ]:
            match = term_tests[term_tests["term"] == term_key]
            if match.empty:
                print(f"WARNING: could not find term '{term_key}' in wald_test_terms output for {endpoint}.")
                continue
            p = float(match["pvalue"].iloc[0])
            confirmatory_family.append({"endpoint": endpoint, "test": label, "p_value": p})

        grid, X_grid = build_cell_grid_and_design(model)
        validate_against_raw_means(df, grid, X_grid, model, endpoint)

        idx, delta = per_cell_delta_vectors(grid, X_grid)
        res = compute_contrasts_for_endpoint(model, endpoint, idx, delta)

        all_per_cell.append(res["per_cell"])
        all_h1.append(res["h1_contrasts"])
        all_h2.append(res["h2_contrasts"])

        # SAP 8 items 3-4: the two marginal (equal-weighted) contrasts
        marginal_b4b1 = res["h1_contrasts"].iloc[-1]
        marginal_u100u10 = res["h2_contrasts"].iloc[-1]
        confirmatory_family.append({"endpoint": endpoint, "test": "B4-B1 marginal overhead contrast",
                                     "p_value": float(marginal_b4b1["p_value"])})
        confirmatory_family.append({"endpoint": endpoint, "test": "u100-u10 marginal overhead contrast",
                                     "p_value": float(marginal_u100u10["p_value"])})

        print(term_tests[["term", "statistic", "pvalue"]].to_string(index=False))

    term_tests_df = pd.concat(all_term_tests, ignore_index=True)
    per_cell_df = pd.concat(all_per_cell, ignore_index=True)
    h1_df = pd.concat(all_h1, ignore_index=True)
    h2_df = pd.concat(all_h2, ignore_index=True)
    confirmatory_df = pd.DataFrame(confirmatory_family)

    # -- Holm correction over the pre-specified confirmatory family (12 tests) --
    reject, p_holm, _, _ = multipletests(confirmatory_df["p_value"].values, alpha=0.05, method="holm")
    confirmatory_df["p_holm"] = p_holm
    confirmatory_df["reject_at_0.05"] = reject

    # -- write outputs --
    term_tests_df.to_csv(out_dir / "model_a_term_tests.csv", index=False)
    per_cell_df.to_csv(out_dir / "model_a_per_cell_overhead.csv", index=False)
    h1_df.to_csv(out_dir / "model_a_h1_impairment_contrasts.csv", index=False)
    h2_df.to_csv(out_dir / "model_a_h2_load_contrasts.csv", index=False)
    confirmatory_df.to_csv(out_dir / "model_a_confirmatory_family_holm.csv", index=False)

    print("\n=== Confirmatory family (Holm-adjusted, SAP section 8, items 1-4) ===")
    print(confirmatory_df.to_string(index=False))
    print(f"\nWrote outputs to {out_dir}:")
    for f in ["model_a_term_tests.csv", "model_a_per_cell_overhead.csv",
              "model_a_h1_impairment_contrasts.csv", "model_a_h2_load_contrasts.csv",
              "model_a_confirmatory_family_holm.csv"]:
        print(f"  - {f}")


if __name__ == "__main__":
    main()