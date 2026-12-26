#!/usr/bin/env python3
"""
add_phase_features.py

Joins per-trial phase-timing features, derived from each trial's
pcap_stream_metrics.csv (as produced by extract_stream_metrics.py and
reorganized by reorg_by_cell.py), onto the existing trial-level master
CSV (one row per cell_name + repetition), for use in the H3 mechanism
regression.

Design decisions baked into this script (see research notes for the
full reasoning behind each):

  - Phase timings are summarized per trial as both P95 and median
    (P50), not mean. P95 matches the trial-level DV (P95 latency)
    already in the master CSV -- H3 is specifically a claim about
    tail-latency mechanisms, so a mean phase time would answer a
    different question than the one being asked. Median is included
    alongside it as a central-tendency companion, so an H3 analysis can
    tell apart a shift in the tail from a shift in the whole
    distribution.

  - "phase_available_rate" (fraction of a trial's TCP streams that had
    a decrypted GET request) is recorded as its own column rather than
    silently averaging over only the streams that succeeded. Streams
    without a decrypted GET are disproportionately the worst-behaved
    ones (a lost/retransmitted segment can prevent reassembly), so this
    rate is expected to fall as network impairment increases -- exactly
    the cells the KEM x Network Condition interaction (H2) depends on.
    Recording this rate lets it be modeled as a covariate instead of an
    invisible bias, and no trial is dropped for having a low rate.

  - Only three of the six phases (tls_negotiation_ms, ttfb_ms,
    response_transfer_ms) are gated by a decrypted GET request and thus
    share the phase_available_rate denominator. The other three
    (pure_tcp_handshake_ms, client_key_prep_ms, teardown_ms) and the
    full-request span (stream_span_ms) rely only on TCP flags / the
    unencrypted ClientHello and are available for nearly every stream.
    A per-column n_valid_<phase> count is recorded alongside every P95
    so the two situations aren't silently conflated, and so a P95 built
    on a very small sample can be spotted before it's trusted.

  - Retransmissions are recorded as a single trial-level average
    (mean retransmission_count across all streams in the trial), NOT
    broken out per phase. Attributing an individual retransmission to a
    specific phase would require matching the resent segment back to an
    original-attempt timestamp by TCP sequence number -- and the point
    where this pipeline captures packets (on the router, downstream of
    the netem qdisc that injects loss) means a segment actually dropped
    by netem is never recorded twice in the capture in the first place.
    So exactly the loss events this study cares about most would be
    invisible to a phase-attribution scheme, while unrelated
    retransmissions would still show up -- a biased predictor. A single
    undifferentiated trial-level count avoids importing that bias into
    the confirmatory H3 regression, and matches research_plan.md's
    original specification of beta_3 as "Retransmissions", not
    "Retransmissions per phase".

A trial whose pcap_stream_metrics.csv cannot be found or read is NOT
dropped from the output -- its new columns are left as NaN and it is
flagged via phase_data_matched=False, so missing phase data stays
visible in the output rather than silently shrinking the dataset.

Usage:
    python3 add_phase_features.py \
        --master-csv /path/to/experimental_data_by_cell_filtered_master.csv \
        --by-cell-dir /path/to/COLLECTION_DIR_by_cell \
        --output /path/to/master_with_phases.csv

Requires: pandas.
"""

import argparse
import sys
from pathlib import Path

import pandas as pd

# Maps each source column in pcap_stream_metrics.csv to the short label
# used to build this script's output column names (p95_<label>_ms,
# p50_<label>_ms, n_valid_<label>). stream_span_ms is the full first-packet-to-last-packet
# span of the stream -- i.e. the pcap-measured analogue of "full request
# latency" -- included alongside the six named phases so it can be
# compared against the Locust-measured latency percentiles already in
# the master CSV.
PHASE_LABELS = {
    "pure_tcp_handshake_ms": "pure_tcp_handshake",
    "client_key_prep_ms": "client_key_prep",
    "tls_negotiation_ms": "tls_negotiation",
    "ttfb_ms": "ttfb",
    "response_transfer_ms": "response_transfer",
    "teardown_ms": "teardown",
    "stream_span_ms": "full_request",
}

REQUIRED_STREAM_COLUMNS = ["phase_available", "retransmission_count"] + list(PHASE_LABELS.keys())


def die(msg: str) -> None:
    print(f"ERROR: {msg}", file=sys.stderr)
    sys.exit(1)


def trial_stream_csv_path(by_cell_dir: Path, cell_name: str, repetition: int) -> Path:
    """
    Locates a trial's pcap_stream_metrics.csv under the reorganized
    "by cell" tree produced by reorg_by_cell.py:
        by_cell_dir / cell_name / rep_<repetition> / pcap_stream_metrics.csv
    """
    return by_cell_dir / cell_name / f"rep_{repetition}" / "pcap_stream_metrics.csv"


def compute_trial_phase_features(stream_csv_path: Path, log) -> dict:
    """
    Reads one trial's pcap_stream_metrics.csv and returns a dict of the
    new trial-level columns to attach to that trial's row in the master
    CSV. Returns None if the file is missing, unreadable, or missing an
    expected column, so the caller can flag the trial as unmatched
    rather than crash the whole run over one bad trial.
    """
    if not stream_csv_path.exists():
        log(f"    WARNING: {stream_csv_path} not found.")
        return None

    try:
        df = pd.read_csv(stream_csv_path)
    except Exception as e:
        log(f"    WARNING: failed to read {stream_csv_path}: {e}")
        return None

    missing_cols = [c for c in REQUIRED_STREAM_COLUMNS if c not in df.columns]
    if missing_cols:
        log(f"    WARNING: {stream_csv_path} is missing expected column(s): {missing_cols}")
        return None

    n_streams_total = len(df)
    if n_streams_total == 0:
        log(f"    WARNING: {stream_csv_path} has no stream rows.")
        return None

    n_phase_available = int(df["phase_available"].sum())
    phase_available_rate = n_phase_available / n_streams_total

    features = {
        "n_streams_total": n_streams_total,
        "n_phase_available": n_phase_available,
        "phase_available_rate": phase_available_rate,
        "avg_retransmissions_per_stream": df["retransmission_count"].mean(),
    }

    # P95 and median (matching the trial-level P95 latency already in
    # the master CSV -- see module docstring) plus a valid-sample-count,
    # computed independently for every phase column since each has its
    # own NaN pattern (again see module docstring re: which phases are
    # gated by a decrypted GET vs. available for nearly every stream).
    for source_col, label in PHASE_LABELS.items():
        values = df[source_col]
        n_valid = int(values.notna().sum())
        p95 = values.quantile(0.95) if n_valid > 0 else float("nan")
        p50 = values.quantile(0.50) if n_valid > 0 else float("nan")
        features[f"p95_{label}_ms"] = p95
        features[f"p50_{label}_ms"] = p50
        features[f"n_valid_{label}"] = n_valid

    return features


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--master-csv", required=True, type=str,
                         help="Path to the existing trial-level master CSV.")
    parser.add_argument("--by-cell-dir", required=True, type=str,
                         help="Path to the reorg_by_cell.py output directory "
                              "(contains <cell_name>/rep_<N>/pcap_stream_metrics.csv).")
    parser.add_argument("--output", type=str, default=None,
                         help="Output CSV path (default: <master_csv stem>_with_phases.csv, "
                              "written alongside the input master CSV).")
    args = parser.parse_args()

    master_csv = Path(args.master_csv).expanduser().resolve()
    by_cell_dir = Path(args.by_cell_dir).expanduser().resolve()

    if not master_csv.is_file():
        die(f"{master_csv} is not a file.")
    if not by_cell_dir.is_dir():
        die(f"{by_cell_dir} is not a directory.")

    output_path = (Path(args.output).expanduser().resolve() if args.output
                   else master_csv.with_name(f"{master_csv.stem}_with_phases.csv"))

    # Logged to a file (flushed every line, matching reorg_by_cell.py's
    # convention) so a partial log survives even if the run is interrupted
    # partway through a large collection.
    log_path = output_path.with_name(f"{output_path.stem}_log.txt")
    log_file = open(log_path, "w")

    def log(msg: str = "") -> None:
        print(msg)
        log_file.write(msg + "\n")
        log_file.flush()

    try:
        master_df = pd.read_csv(master_csv)
        for required in ("cell_name", "repetition"):
            if required not in master_df.columns:
                die(f"master CSV is missing required column '{required}'.")

        log(f"Loaded {len(master_df)} trial row(s) from {master_csv}")
        log(f"Reading per-trial phase data from {by_cell_dir}")
        log("")

        matched = 0
        unmatched = []
        feature_rows = []

        for _, row in master_df.iterrows():
            cell_name = row["cell_name"]
            repetition = int(row["repetition"])
            stream_csv_path = trial_stream_csv_path(by_cell_dir, cell_name, repetition)

            log(f"[{cell_name} / rep {repetition}] {stream_csv_path}")
            features = compute_trial_phase_features(stream_csv_path, log)

            if features is None:
                unmatched.append((cell_name, repetition))
                row_features = {"phase_data_matched": False}
            else:
                matched += 1
                row_features = {"phase_data_matched": True, **features}

            feature_rows.append(row_features)

        # Building the features DataFrame from a list of dicts means any
        # trial missing a key (i.e. every new column, for an unmatched
        # trial) is automatically filled with NaN rather than dropped --
        # every row of master_df keeps a corresponding row here, in order.
        features_df = pd.DataFrame(feature_rows)
        result = pd.concat([master_df.reset_index(drop=True), features_df], axis=1)

        result.to_csv(output_path, index=False)

        log("")
        log("=" * 70)
        log(f"Done. matched={matched} unmatched={len(unmatched)} total={len(master_df)}")
        if unmatched:
            log("Unmatched trials (new columns left as NaN, row retained):")
            for cell_name, repetition in unmatched:
                log(f"  - {cell_name} / rep {repetition}")
    finally:
        log_file.close()

    print(f"\nWrote {output_path}")
    print(f"Log written to {log_path}")


if __name__ == "__main__":
    main()