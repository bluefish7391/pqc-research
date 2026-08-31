#!/usr/bin/env python3
"""
Perform Welch's t-tests comparing classical vs. hybrid latency (P50/P90/P95)
for each matched cell pair in a master CSV produced by build_master_csv.py.

Cells are paired by their shared suffix, e.g.:
  classical_u100_rtt100ms_loss2pct  <->  hybrid_u100_rtt100ms_loss2pct

Usage:
  python3 analysis/ttest_classical_vs_hybrid.py /path/to/master.csv [--output OUTPUT_CSV] [--alpha 0.05]
"""

import argparse
import csv
import sys
from pathlib import Path
from scipy import stats

METRICS = ["p50_latency_ms", "p90_latency_ms", "p95_latency_ms"]


def load_rows(csv_path: Path):
    with open(csv_path, newline="") as f:
        reader = csv.DictReader(f)
        return list(reader)


def group_by_cell(rows):
    """Group rows by cell_name, collecting per-metric lists of float values."""
    cells = {}
    for row in rows:
        cell = row["cell_name"]
        entry = cells.setdefault(cell, {"kem_group": row["kem_group"], **{m: [] for m in METRICS}})
        for m in METRICS:
            entry[m].append(float(row[m]))
    return cells


def pair_cells(cells):
    """Match classical_<suffix> with hybrid_<suffix> cells."""
    pairs = {}
    for cell_name, data in cells.items():
        kem = data["kem_group"]
        if kem not in ("classical", "hybrid"):
            continue
        suffix = cell_name[len(kem) + 1:]
        pair = pairs.setdefault(suffix, {})
        pair[kem] = data
    return pairs


def run_ttests(pairs, alpha):
    results = []
    for suffix, pair in sorted(pairs.items()):
        if "classical" not in pair or "hybrid" not in pair:
            missing = "hybrid" if "hybrid" not in pair else "classical"
            print(f"warning: skipping '{suffix}' (missing {missing} cell)", file=sys.stderr)
            continue
        for metric in METRICS:
            classical_vals = pair["classical"][metric]
            hybrid_vals = pair["hybrid"][metric]
            t_stat, p_value = stats.ttest_ind(classical_vals, hybrid_vals, equal_var=False)
            classical_mean = sum(classical_vals) / len(classical_vals)
            hybrid_mean = sum(hybrid_vals) / len(hybrid_vals)
            results.append({
                "cell_suffix": suffix,
                "metric": metric,
                "classical_n": len(classical_vals),
                "hybrid_n": len(hybrid_vals),
                "classical_mean_ms": classical_mean,
                "hybrid_mean_ms": hybrid_mean,
                "mean_diff_ms": hybrid_mean - classical_mean,
                "t_statistic": t_stat,
                "p_value": p_value,
                "significant": p_value < alpha,
            })
    return results


def write_output(results, output_path):
    fieldnames = [
        "cell_suffix", "metric", "classical_n", "hybrid_n",
        "classical_mean_ms", "hybrid_mean_ms", "mean_diff_ms",
        "t_statistic", "p_value", "significant",
    ]
    with open(output_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(results)


def print_summary(results, alpha):
    print(f"\n{'cell_suffix':35s} {'metric':16s} {'classical_mean':>15s} {'hybrid_mean':>15s} {'diff':>10s} {'t_stat':>9s} {'p_value':>10s}  sig")
    for r in results:
        sig_marker = "*" if r["significant"] else ""
        print(
            f"{r['cell_suffix']:35s} {r['metric']:16s} "
            f"{r['classical_mean_ms']:15.3f} {r['hybrid_mean_ms']:15.3f} "
            f"{r['mean_diff_ms']:10.3f} {r['t_statistic']:9.3f} {r['p_value']:10.4g}  {sig_marker}"
        )
    total = len(results)
    sig_count = sum(1 for r in results if r["significant"])
    print(f"\n{sig_count}/{total} comparisons significant at alpha={alpha}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("master_csv", type=Path, help="Absolute path to the master CSV")
    parser.add_argument("--output", type=Path, default=None, help="Path to write results CSV (default: <master_csv_stem>_ttest_results.csv next to input)")
    parser.add_argument("--alpha", type=float, default=0.05, help="Significance threshold (default: 0.05)")
    args = parser.parse_args()

    if not args.master_csv.is_file():
        parser.error(f"file not found: {args.master_csv}")

    rows = load_rows(args.master_csv)
    cells = group_by_cell(rows)
    pairs = pair_cells(cells)
    results = run_ttests(pairs, args.alpha)

    if not results:
        print("No matched classical/hybrid pairs found; nothing to test.", file=sys.stderr)
        sys.exit(1)

    output_path = args.output or args.master_csv.with_name(f"{args.master_csv.stem}_ttest_results.csv")
    write_output(results, output_path)
    print_summary(results, args.alpha)
    print(f"\nResults written to {output_path}")


if __name__ == "__main__":
    main()
