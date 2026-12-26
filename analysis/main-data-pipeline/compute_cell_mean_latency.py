#!/usr/bin/env python3
"""
compute_cell_mean_latency.py

Takes a filtered by-cell directory produced by filter_for_window.py and writes a CSV
with one row per cell:

    cell_name, rep_mean_latency_ms, overall_mean_latency_ms

rep_mean_latency_ms is the mean stream_span_ms of each repetition, separated by
semicolons and ordered by repetition number (rep_1 first). overall_mean_latency_ms
is the mean of those per-repetition means. Repetitions with a missing/empty
pcap_stream_metrics.csv are skipped with a warning.

Usage:
    python3 compute_cell_mean_latency.py <by_cell_dir_filtered> [--output OUTPUT_CSV]

Options:
    --output OUTPUT_CSV   Explicit output CSV path (default: sibling of by_cell_dir,
                          named <by_cell_dir_name>_cell_mean_latency.csv)
"""

import argparse
import csv
import ntpath
import re
import statistics
import sys
from pathlib import Path

REP_DIR_RE = re.compile(r"^rep_(?P<num>\d+)$")
LATENCY_COLUMN = "stream_span_ms"


def resolve_by_cell_dir(raw_arg: str) -> Path:
    """Resolve input directory path (absolute or relative)."""
    raw = raw_arg.strip()

    if re.match(r"^[A-Za-z]:[^\\/].+", raw):
        sys.exit(
            "ERROR: invalid Windows path format. In Git Bash, either use forward slashes "
            "(e.g. C:/Work/pqc-research/pilot_by_cell) or quote/escape backslashes "
            "(e.g. 'C:\\\\Work\\\\pqc-research\\\\pilot_by_cell')."
        )

    if ntpath.isabs(raw) or Path(raw).is_absolute():
        by_cell_dir = Path(raw).resolve()
    else:
        by_cell_dir = (Path.cwd() / raw).resolve()

    if not by_cell_dir.is_dir():
        sys.exit(f"ERROR: by-cell directory not found: {by_cell_dir}")
    return by_cell_dir


def visible_subdirs(path: Path):
    """Subdirectories of `path`, skipping dotfiles/dirs, sorted for stable ordering."""
    return sorted(p for p in path.iterdir() if p.is_dir() and not p.name.startswith("."))


def find_cell_reps(by_cell_dir: Path):
    """Returns a dict mapping cell_name -> list of (rep_number, rep_dir), sorted by rep number."""
    cell_reps = {}
    for cell_dir in visible_subdirs(by_cell_dir):
        reps = []
        for rep_dir in visible_subdirs(cell_dir):
            match = REP_DIR_RE.fullmatch(rep_dir.name)
            if match is None:
                print(f"  WARNING: skipping unexpected directory {rep_dir} "
                      f"(does not match 'rep_<N>').")
                continue
            reps.append((int(match.group("num")), rep_dir))
        reps.sort(key=lambda pair: pair[0])
        if not reps:
            print(f"  WARNING: no rep_<N> directories found under cell {cell_dir}")
        cell_reps[cell_dir.name] = reps
    return cell_reps


def parse_float(value):
    """Safely parse a float from a string, returning None on failure."""
    if value is None or value == "":
        return None
    try:
        return float(value)
    except ValueError:
        return None


def rep_mean_latency(rep_dir: Path):
    """Mean stream_span_ms for one rep, or None if the file is missing or has no valid values."""
    csv_path = rep_dir / "pcap_stream_metrics.csv"
    if not csv_path.is_file():
        return None

    values = []
    with open(csv_path, newline="") as f:
        reader = csv.DictReader(f)
        if LATENCY_COLUMN not in (reader.fieldnames or []):
            return None
        for row in reader:
            value = parse_float(row.get(LATENCY_COLUMN))
            if value is not None:
                values.append(value)
    return statistics.fmean(values) if values else None


def main():
    parser = argparse.ArgumentParser(
        description="Per-cell mean request completion time (stream_span_ms) across repetitions."
    )
    parser.add_argument(
        "by_cell_dir",
        help="Path to a directory produced by filter_for_window.py (absolute or relative).",
    )
    parser.add_argument(
        "--output",
        type=str,
        default=None,
        help="Output CSV path (default: sibling of by_cell_dir, named "
             "<by_cell_dir_name>_cell_mean_latency.csv)",
    )
    args = parser.parse_args()

    by_cell_dir = resolve_by_cell_dir(args.by_cell_dir)
    output_path = (
        Path(args.output).expanduser().resolve()
        if args.output
        else by_cell_dir.parent / f"{by_cell_dir.name}_cell_mean_latency.csv"
    )

    cell_reps = find_cell_reps(by_cell_dir)
    if not cell_reps:
        sys.exit(f"FATAL: no cell directories found under {by_cell_dir}. Check the path and layout.")

    warnings = 0
    rows = []
    for cell_name in sorted(cell_reps):
        means = []
        for rep_number, rep_dir in cell_reps[cell_name]:
            mean = rep_mean_latency(rep_dir)
            if mean is None:
                print(f"  WARNING: {cell_name}/rep_{rep_number}: no valid {LATENCY_COLUMN} data; skipped.")
                warnings += 1
                continue
            means.append(mean)

        if not means:
            print(f"  WARNING: {cell_name}: no valid repetitions.")
            warnings += 1
            rows.append({"cell_name": cell_name, "rep_mean_latency_ms": "", "overall_mean_latency_ms": ""})
            continue

        rows.append(
            {
                "cell_name": cell_name,
                "rep_mean_latency_ms": ";".join(f"{m:.3f}" for m in means),
                "overall_mean_latency_ms": f"{statistics.fmean(means):.3f}",
            }
        )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["cell_name", "rep_mean_latency_ms", "overall_mean_latency_ms"]
        )
        writer.writeheader()
        writer.writerows(rows)

    print(f"Wrote {len(rows)} cell(s) to {output_path}")
    if warnings:
        print(f"{warnings} warning(s)")


if __name__ == "__main__":
    main()
