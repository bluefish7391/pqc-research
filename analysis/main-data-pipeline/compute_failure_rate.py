#!/usr/bin/env python3
"""
compute_failure_rate.py

Computes the per-trial handshake failure rate directly from Locust's raw
worker_*_requests.csv files, using the same warmup/cooldown windowing logic
as filter_for_window.py / compute_cell_cv.py (WARMUP_SEC, COOLDOWN_SEC,
ANALYSIS_HANDSHAKE_TARGET), but applied to request start/end timestamps
instead of pcap packet timestamps.

Note: the "success" column written by locustfile.py is actually
`exception is not None`, i.e. it reads "True" when the request FAILED and
"False" when it succeeded. This script accounts for that inversion.

Expected input layout (the ORIGINAL experimental data directory, as
produced by run_matrix.sh / run_trial.sh -- NOT a reorg_by_cell.py output):

    COLLECTION_DIR/
      <cell_name>/
        <cell_name>_rep<N>/
          locust/requests/worker_*.csv
        ...
      ...

Usage:
    python3 compute_failure_rate.py <collection_dir> [--output OUTPUT_CSV]
"""

import argparse
import csv
import re
import sys
from pathlib import Path

# ---- Tunable constants (match compute_cell_cv.py / filter_for_window.py) ------------------------
WARMUP_SEC = 10          # seconds after trial start to discard (request-time)
COOLDOWN_SEC = 10        # seconds before trial end to discard (request-time)
ANALYSIS_HANDSHAKE_TARGET = 10_000  # handshakes used for analysis; filter to this count
TRIAL_DIR_RE_TEMPLATE = r"^{cell_name}_rep(\d+)$"
# ------------------------------------------------------------------------------------------------


def visible_subdirs(path: Path):
    """Subdirectories of `path`, skipping dotfiles/dirs, sorted for stable ordering."""
    return sorted(p for p in path.iterdir() if p.is_dir() and not p.name.startswith("."))


def find_trials(collection_dir: Path, log_lines: list):
    """Walks COLLECTION_DIR and returns (cell_name, rep_number, trial_dir) for every trial."""
    trials = []
    for cell_dir in visible_subdirs(collection_dir):
        pattern = re.compile(TRIAL_DIR_RE_TEMPLATE.format(cell_name=re.escape(cell_dir.name)))
        found_any = False
        for trial_dir in visible_subdirs(cell_dir):
            match = pattern.fullmatch(trial_dir.name)
            if match is None:
                log_lines.append(f"  WARNING: skipping unexpected directory {trial_dir} "
                                  f"(does not match '<cell_name>_rep<N>').")
                continue
            found_any = True
            trials.append((cell_dir.name, int(match.group(1)), trial_dir))
        if not found_any:
            log_lines.append(f"  WARNING: no trial directories found under cell {cell_dir}")
    return trials


def parse_int(value):
    if value is None or value == "":
        return None
    try:
        return int(value)
    except ValueError:
        return None


def load_trial_requests(trial_dir: Path):
    """
    Loads and concatenates every locust/requests/worker_*.csv file for one trial.
    Returns a list of dicts with parsed start_time_ns/end_time_ns and the raw
    "success" (really "failed") flag, or None if no worker CSVs are found.
    """
    requests_dir = trial_dir / "locust" / "requests"
    if not requests_dir.is_dir():
        return None

    worker_csvs = sorted(requests_dir.glob("worker_*.csv"))
    if not worker_csvs:
        return None

    rows = []
    for csv_path in worker_csvs:
        with open(csv_path, newline="") as f:
            reader = csv.DictReader(f)
            for row in reader:
                rows.append(
                    {
                        "start_time_ns": parse_int(row.get("start_time_ns")),
                        "end_time_ns": parse_int(row.get("end_time_ns")),
                        "failed": (row.get("success", "").strip().lower() == "true"),
                    }
                )
    return rows


def compute_window_and_failure_rate(rows):
    """
    Determines the trial's analysis window (warmup/cooldown-trimmed, capped at
    ANALYSIS_HANDSHAKE_TARGET requests in time order) and the failure rate
    within it.

    Returns (requests_in_window, failures_in_window, failure_rate, counts_dict)
    or (0, 0, None, counts_dict) if no eligible rows remain.
    """
    zero_counts = {
        "total_count": len(rows),
        "unmatched_count": 0,
        "warm_count": 0,
        "eligible_count": 0,
        "cooldown_count": 0,
    }

    valid = [r for r in rows if r["start_time_ns"] is not None and r["end_time_ns"] is not None]
    unmatched_count = len(rows) - len(valid)
    if not valid:
        counts = dict(zero_counts)
        counts["unmatched_count"] = unmatched_count
        return 0, 0, None, counts

    t_start = min(r["start_time_ns"] for r in valid)
    t_end = max(r["end_time_ns"] for r in valid)
    warmup_cutoff_ns = t_start + WARMUP_SEC * 1_000_000_000
    cooldown_cutoff_ns = t_end - COOLDOWN_SEC * 1_000_000_000

    warm = [r for r in valid if r["start_time_ns"] < warmup_cutoff_ns]
    cooldown = [r for r in valid if r["end_time_ns"] > cooldown_cutoff_ns]
    eligible = [
        r for r in valid
        if r["start_time_ns"] >= warmup_cutoff_ns and r["end_time_ns"] <= cooldown_cutoff_ns
    ]
    eligible.sort(key=lambda r: r["start_time_ns"])

    counts = {
        "total_count": len(rows),
        "unmatched_count": unmatched_count,
        "warm_count": len(warm),
        "eligible_count": len(eligible),
        "cooldown_count": len(cooldown),
    }

    if not eligible:
        return 0, 0, None, counts

    window = (
        eligible[:ANALYSIS_HANDSHAKE_TARGET]
        if len(eligible) >= ANALYSIS_HANDSHAKE_TARGET
        else eligible
    )

    failures = sum(1 for r in window if r["failed"])
    return len(window), failures, failures / len(window), counts


def main():
    parser = argparse.ArgumentParser(
        description="Compute per-trial handshake failure rate from raw Locust requests CSVs."
    )
    parser.add_argument(
        "collection_dir",
        help="Path to the original experimental data directory (as produced by run_matrix.sh).",
    )
    parser.add_argument(
        "--output",
        type=str,
        default=None,
        help="Output CSV path (default: <collection_dir>/failure_rates.csv)",
    )
    args = parser.parse_args()

    collection_dir = Path(args.collection_dir).expanduser().resolve()
    if not collection_dir.is_dir():
        sys.exit(f"ERROR: collection directory not found: {collection_dir}")

    output_path = (
        Path(args.output).expanduser().resolve()
        if args.output
        else collection_dir / "failure_rates.csv"
    )

    log_lines = []
    trials = find_trials(collection_dir, log_lines)
    if not trials:
        print(f"FATAL: no trial directories found under {collection_dir}. Check the path and layout.")
        sys.exit(1)

    print(f"Found {len(trials)} trial(s) under {collection_dir}.")
    print()

    results = []
    for cell_name, rep_number, trial_dir in sorted(trials):
        print(f"Processing {cell_name}/rep_{rep_number}...")
        rows = load_trial_requests(trial_dir)
        if rows is None:
            log_lines.append(f"{cell_name}/rep_{rep_number}: no locust/requests/worker_*.csv files found")
            continue

        requests_in_window, failures_in_window, failure_rate, counts = compute_window_and_failure_rate(rows)

        if counts["eligible_count"] < ANALYSIS_HANDSHAKE_TARGET:
            log_lines.append(
                f"{cell_name}/rep_{rep_number}: only {counts['eligible_count']} eligible rows "
                f"(target={ANALYSIS_HANDSHAKE_TARGET}); total={counts['total_count']}, "
                f"unmatched={counts['unmatched_count']}, warm={counts['warm_count']}, "
                f"cooldown={counts['cooldown_count']}"
            )

        if failure_rate is None:
            log_lines.append(f"{cell_name}/rep_{rep_number}: no eligible requests in window; skipping")
            continue

        results.append(
            {
                "cell_name": cell_name,
                "repetition": rep_number,
                "requests_in_window": requests_in_window,
                "failures_in_window": failures_in_window,
                "failure_rate": failure_rate,
            }
        )
        print(f"    requests_in_window={requests_in_window} failures_in_window={failures_in_window} "
              f"failure_rate={failure_rate:.4%}")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["cell_name", "repetition", "requests_in_window", "failures_in_window", "failure_rate"]
        )
        writer.writeheader()
        for row in results:
            writer.writerow(row)

    log_path = output_path.with_name(output_path.stem + "_summary.log")
    with open(log_path, "w") as f:
        f.write(f"Failure rate computation summary\n")
        f.write(f"Input directory: {collection_dir}\n")
        f.write(f"Filtering parameters:\n")
        f.write(f"  WARMUP_SEC={WARMUP_SEC}, COOLDOWN_SEC={COOLDOWN_SEC}\n")
        f.write(f"  ANALYSIS_HANDSHAKE_TARGET={ANALYSIS_HANDSHAKE_TARGET}\n")
        f.write("\n")
        if log_lines:
            f.write("Warnings:\n")
            for line in log_lines:
                f.write(f"  {line}\n")
        else:
            f.write("No warnings.\n")

    print(f"\nWrote {len(results)} trial result(s) to {output_path}")
    print(f"Wrote summary to {log_path}")
    if log_lines:
        print(f"{len(log_lines)} warning(s) logged")


if __name__ == "__main__":
    main()
