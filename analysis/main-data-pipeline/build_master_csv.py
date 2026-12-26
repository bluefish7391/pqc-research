#!/usr/bin/env python3
"""
build_master_csv.py

Takes a filtered by-cell directory produced by filter_for_window.py and builds a
single master CSV, as a sibling of that directory, with one row per trial
(cell x repetition).

Each row has the trial's conditions (kem group, concurrent users, network
condition label B1-B4) plus P50/P90/P95 handshake latency, ClientHello/
ServerHello length and packet-span statistics, and throughput (computed from
that trial's already-filtered pcap_stream_metrics.csv), the trial's IP
fragmentation count (copied from fragmentation_summary.csv), and per-container
CPU/memory/network stats (computed from the already-filtered
container_stats/*_cpu_matrix_*.csv files).

Expected input layout (as produced by filter_for_window.py):

    BY_CELL_DIR_filtered/
      <cell_name>/
        rep_<N>/
          pcap_stream_metrics.csv
          fragmentation_summary.csv
          container_stats/
            nginx_cpu_matrix_<run_id>.csv
            locust_cpu_matrix_<run_id>.csv
            router_cpu_matrix_<run_id>.csv
        ...
      ...

Cell names are expected to match "<kem_group>_u<users>_rtt<rtt>ms_loss<loss>pct".

Optionally joins a failure_rate column from a compute_failure_rate.py output
CSV (matched on cell_name + repetition).

Usage:
    python3 build_master_csv.py <by_cell_dir_filtered> [--output OUTPUT_CSV] [--failure-rates FAILURE_RATES_CSV]

Options:
    --output OUTPUT_CSV          Explicit output CSV path (default: sibling of
                                  by_cell_dir, named <by_cell_dir_name>_master.csv)
    --failure-rates FAILURE_RATES_CSV
                                  Path to a compute_failure_rate.py output CSV to join
                                  in as a failure_rate column
"""

import argparse
import csv
import ntpath
import re
import statistics
import sys
from pathlib import Path

CELL_NAME_RE = re.compile(
    r"^(?P<kem_group>[A-Za-z0-9]+)_u(?P<concurrent_users>\d+)_rtt(?P<rtt_ms>\d+)ms_loss(?P<loss_pct>\d+)pct$"
)
REP_DIR_RE = re.compile(r"^rep_(?P<num>\d+)$")
PERCENTILE_SPECS = (("p50_latency_ms", 50.0), ("p90_latency_ms", 90.0), ("p95_latency_ms", 95.0))

# Mirrors NETWORK_CONDITIONS in main/orchestration/experimental_vars.sh.
NETWORK_CONDITION_LABELS = {
    (10, 0): "B1",
    (50, 1): "B2",
    (100, 2): "B3",
    (200, 5): "B4",
}

# Containers monitored by run_trial.sh (see container_stats/*_cpu_matrix_*.csv).
CONTAINERS = ("nginx", "locust", "router")

# Docker stats size-suffix factors, mirrors collection_cleaner/constants.py UNIT_FACTORS.
SIZE_TOKEN_RE = re.compile(r"^([+-]?(?:\d+(?:\.\d*)?|\.\d+))\s*([A-Za-z]*)$")
SI_UNIT_ALIASES = {"kb": "KB", "mb": "MB", "gb": "GB", "tb": "TB"}
UNIT_FACTORS = {
    "": 1.0,
    "B": 1.0,
    "KB": 1000.0,
    "MB": 1000.0**2,
    "GB": 1000.0**3,
    "TB": 1000.0**4,
    "KIB": 1024.0,
    "MIB": 1024.0**2,
    "GIB": 1024.0**3,
    "TIB": 1024.0**4,
}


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
    """Walks BY_CELL_DIR and returns a dict mapping cell_name -> list of (rep_number, rep_dir)."""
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


def parse_cell_name(cell_name: str):
    """Parses a cell name into its trial conditions, or None if it doesn't match."""
    match = CELL_NAME_RE.fullmatch(cell_name)
    if match is None:
        return None
    rtt_ms = int(match.group("rtt_ms"))
    loss_pct = int(match.group("loss_pct"))
    network_condition = NETWORK_CONDITION_LABELS.get((rtt_ms, loss_pct))
    if network_condition is None:
        return None
    return {
        "kem_group": match.group("kem_group"),
        "concurrent_users": int(match.group("concurrent_users")),
        "network_condition": network_condition,
    }


def parse_float(value):
    """Safely parse a float from a string, returning None on failure."""
    if value is None or value == "":
        return None
    try:
        return float(value)
    except ValueError:
        return None


def parse_percent(value):
    """Parses a Docker stats percent string (e.g. "12.34%") to a float."""
    if value is None:
        return None
    text = value.strip()
    if not text:
        return None
    if text.endswith("%"):
        text = text[:-1]
    return parse_float(text)


def parse_size_scalar(token):
    """Parses a Docker stats size token (e.g. "512MB", "1.2GiB") to bytes."""
    token = token.strip()
    if not token:
        return None
    match = SIZE_TOKEN_RE.match(token)
    if not match:
        return None
    num = float(match.group(1))
    unit = match.group(2).strip()
    unit_key = SI_UNIT_ALIASES.get(unit.lower(), unit.upper())
    factor = UNIT_FACTORS.get(unit_key)
    if factor is None:
        return None
    return num * factor


def parse_pair_to_bytes(value):
    """Parses a Docker stats "used/limit" or "rx/tx" pair string to (left_bytes, right_bytes)."""
    if value is None:
        return None, None
    parts = value.split("/")
    if len(parts) != 2:
        return None, None
    return parse_size_scalar(parts[0]), parse_size_scalar(parts[1])


def percentile(values, pct):
    """Nearest-rank percentile on a list of values."""
    if not values:
        return None
    ordered = sorted(values)
    k = max(0, min(len(ordered) - 1, round(pct / 100 * (len(ordered) - 1))))
    return ordered[k]


def mean_std(values):
    """Returns (mean, sample stdev) for a list of floats; stdev is 0.0 for a single value."""
    if not values:
        return None, None
    return statistics.fmean(values), (statistics.stdev(values) if len(values) > 1 else 0.0)


def packet_span_proportions(values):
    """Returns (mean, prop==1, prop>=2, prop>=3) for a list of packet-span counts."""
    if not values:
        return None, None, None, None
    n = len(values)
    return (
        statistics.fmean(values),
        sum(1 for v in values if v == 1) / n,
        sum(1 for v in values if v >= 2) / n,
        sum(1 for v in values if v >= 3) / n,
    )


def load_stream_metrics(rep_dir: Path):
    """Reads per-stream columns from a (already-filtered) pcap_stream_metrics.csv.

    Returns a dict of lists (one entry per stream that had a valid value for that
    column) keyed by: stream_span_ms, handshake_bytes, handshake_packet_count,
    clienthello_length, serverhello_length, clienthello_packet_span,
    serverhello_packet_span, first_pkt_time, last_pkt_time.
    Returns None if the file is missing or lacks the stream_span_ms column
    (latency data is required).
    """
    csv_path = rep_dir / "pcap_stream_metrics.csv"
    if not csv_path.is_file():
        return None

    columns = (
        "stream_span_ms",
        "handshake_bytes",
        "handshake_packet_count",
        "clienthello_length",
        "serverhello_length",
        "clienthello_packet_span",
        "serverhello_packet_span",
        "first_pkt_time",
        "last_pkt_time",
    )
    metrics = {column: [] for column in columns}
    with open(csv_path, newline="") as f:
        reader = csv.DictReader(f)
        if reader.fieldnames is None or "stream_span_ms" not in reader.fieldnames:
            return None
        for row in reader:
            for column in columns:
                value = parse_float(row.get(column))
                if value is not None:
                    metrics[column].append(value)
    return metrics


def throughput_rps(handshake_count, first_pkt_times, last_pkt_times):
    """Requests-per-second over the span of observed packet timestamps, or None."""
    if not first_pkt_times or not last_pkt_times:
        return None
    window_duration_s = max(last_pkt_times) - min(first_pkt_times)
    if window_duration_s <= 0:
        return None
    return handshake_count / window_duration_s


def load_container_stats(rep_dir: Path, container: str):
    """Reads cpu/mem/network samples from a container's *_cpu_matrix_*.csv, or None if absent."""
    matches = sorted((rep_dir / "container_stats").glob(f"{container}_cpu_matrix_*.csv"))
    if not matches:
        return None

    samples = {"cpu_pct": [], "mem_used_bytes": [], "net_rx_bytes": [], "net_tx_bytes": []}
    with open(matches[0], newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            cpu = parse_percent(row.get("CPU_Pct"))
            mem_used, _mem_limit = parse_pair_to_bytes(row.get("Mem_Usage"))
            net_rx, net_tx = parse_pair_to_bytes(row.get("Net_IO_Rx_Tx"))
            if cpu is not None:
                samples["cpu_pct"].append(cpu)
            if mem_used is not None:
                samples["mem_used_bytes"].append(mem_used)
            if net_rx is not None:
                samples["net_rx_bytes"].append(net_rx)
            if net_tx is not None:
                samples["net_tx_bytes"].append(net_tx)
    return samples


def aggregate_container_stats(samples):
    """Returns (cpu_pct_mean, cpu_pct_max, mem_used_bytes_max, net_rx_bytes_max, net_tx_bytes_max)."""
    if not samples:
        return None, None, None, None, None
    return (
        statistics.fmean(samples["cpu_pct"]) if samples["cpu_pct"] else None,
        max(samples["cpu_pct"]) if samples["cpu_pct"] else None,
        max(samples["mem_used_bytes"]) if samples["mem_used_bytes"] else None,
        max(samples["net_rx_bytes"]) if samples["net_rx_bytes"] else None,
        max(samples["net_tx_bytes"]) if samples["net_tx_bytes"] else None,
    )


def load_fragmentation_count(rep_dir: Path):
    """Reads fragmented_packet_count from a trial's fragmentation_summary.csv, or None."""
    csv_path = rep_dir / "fragmentation_summary.csv"
    if not csv_path.is_file():
        return None

    with open(csv_path, newline="") as f:
        reader = csv.DictReader(f)
        row = next(reader, None)
        if row is None:
            return None
        return parse_float(row.get("fragmented_packet_count"))


def load_failure_rates(failure_rates_csv: Path):
    """Reads a compute_failure_rate.py output CSV into a dict keyed by (cell_name, repetition)."""
    failure_rates = {}
    with open(failure_rates_csv, newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            cell_name = row.get("cell_name")
            repetition = parse_float(row.get("repetition"))
            if cell_name is None or repetition is None:
                continue
            failure_rates[(cell_name, int(repetition))] = parse_float(row.get("failure_rate"))
    return failure_rates


def main():
    parser = argparse.ArgumentParser(
        description="Build a master CSV (one row per trial) from a filter_for_window.py output directory."
    )
    parser.add_argument(
        "by_cell_dir",
        help="Path to a directory produced by filter_for_window.py (absolute or relative).",
    )
    parser.add_argument(
        "--output",
        type=str,
        default=None,
        help="Output CSV path (default: sibling of by_cell_dir, named <by_cell_dir_name>_master.csv)",
    )
    parser.add_argument(
        "--failure-rates",
        type=str,
        default=None,
        help="Path to a compute_failure_rate.py output CSV (cell_name, repetition, failure_rate, ...) "
             "to join into the master CSV as a failure_rate column.",
    )
    args = parser.parse_args()

    by_cell_dir = resolve_by_cell_dir(args.by_cell_dir)
    output_csv = (
        Path(args.output).expanduser().resolve()
        if args.output
        else by_cell_dir.parent / f"{by_cell_dir.name}_master.csv"
    )

    failure_rates = {}
    if args.failure_rates:
        failure_rates_csv = Path(args.failure_rates).expanduser().resolve()
        if not failure_rates_csv.is_file():
            sys.exit(f"ERROR: failure-rates CSV not found: {failure_rates_csv}")
        failure_rates = load_failure_rates(failure_rates_csv)

    cell_reps = find_cell_reps(by_cell_dir)
    if not cell_reps:
        sys.exit(f"FATAL: no cell directories found under {by_cell_dir}. Check the path and layout.")

    fieldnames = [
        "cell_name",
        "kem_group",
        "concurrent_users",
        "network_condition",
        "repetition",
        "p50_latency_ms",
        "p90_latency_ms",
        "p95_latency_ms",
        "handshake_count",
        "handshake_bytes_mean",
        "handshake_packet_count_mean",
        "clienthello_length_mean",
        "clienthello_length_std",
        "serverhello_length_mean",
        "serverhello_length_std",
        "clienthello_packet_span_mean",
        "clienthello_packet_span_prop_eq1",
        "clienthello_packet_span_prop_ge2",
        "clienthello_packet_span_prop_ge3",
        "serverhello_packet_span_mean",
        "serverhello_packet_span_prop_eq1",
        "serverhello_packet_span_prop_ge2",
        "serverhello_packet_span_prop_ge3",
        "fragmented_packet_count",
        "throughput_rps",
        "failure_rate",
    ]
    for container in CONTAINERS:
        fieldnames.extend(
            [
                f"{container}_cpu_pct_mean",
                f"{container}_cpu_pct_max",
                f"{container}_mem_used_bytes_max",
                f"{container}_net_rx_bytes_max",
                f"{container}_net_tx_bytes_max",
            ]
        )

    rows_written = 0
    skipped = []
    with open(output_csv, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()

        for cell_name in sorted(cell_reps.keys()):
            conditions = parse_cell_name(cell_name)
            if conditions is None:
                skipped.append(f"{cell_name}: does not match expected cell-name pattern")
                continue

            for rep_number, rep_dir in cell_reps[cell_name]:
                metrics = load_stream_metrics(rep_dir)
                latencies = metrics["stream_span_ms"] if metrics else None
                if not latencies:
                    skipped.append(f"{cell_name}/rep_{rep_number}: no latency data found")
                    continue

                clienthello_length_mean, clienthello_length_std = mean_std(metrics["clienthello_length"])
                serverhello_length_mean, serverhello_length_std = mean_std(metrics["serverhello_length"])
                (
                    clienthello_span_mean,
                    clienthello_span_prop_eq1,
                    clienthello_span_prop_ge2,
                    clienthello_span_prop_ge3,
                ) = packet_span_proportions(metrics["clienthello_packet_span"])
                (
                    serverhello_span_mean,
                    serverhello_span_prop_eq1,
                    serverhello_span_prop_ge2,
                    serverhello_span_prop_ge3,
                ) = packet_span_proportions(metrics["serverhello_packet_span"])
                fragmented_packet_count = load_fragmentation_count(rep_dir)
                trip = throughput_rps(len(latencies), metrics["first_pkt_time"], metrics["last_pkt_time"])

                row = {
                    "cell_name": cell_name,
                    "kem_group": conditions["kem_group"],
                    "concurrent_users": conditions["concurrent_users"],
                    "network_condition": conditions["network_condition"],
                    "repetition": rep_number,
                    "p50_latency_ms": percentile(latencies, 50.0),
                    "p90_latency_ms": percentile(latencies, 90.0),
                    "p95_latency_ms": percentile(latencies, 95.0),
                    "handshake_count": len(latencies),
                    "handshake_bytes_mean": statistics.fmean(metrics["handshake_bytes"])
                    if metrics["handshake_bytes"]
                    else None,
                    "handshake_packet_count_mean": statistics.fmean(metrics["handshake_packet_count"])
                    if metrics["handshake_packet_count"]
                    else None,
                    "clienthello_length_mean": clienthello_length_mean,
                    "clienthello_length_std": clienthello_length_std,
                    "serverhello_length_mean": serverhello_length_mean,
                    "serverhello_length_std": serverhello_length_std,
                    "clienthello_packet_span_mean": clienthello_span_mean,
                    "clienthello_packet_span_prop_eq1": clienthello_span_prop_eq1,
                    "clienthello_packet_span_prop_ge2": clienthello_span_prop_ge2,
                    "clienthello_packet_span_prop_ge3": clienthello_span_prop_ge3,
                    "serverhello_packet_span_mean": serverhello_span_mean,
                    "serverhello_packet_span_prop_eq1": serverhello_span_prop_eq1,
                    "serverhello_packet_span_prop_ge2": serverhello_span_prop_ge2,
                    "serverhello_packet_span_prop_ge3": serverhello_span_prop_ge3,
                    "fragmented_packet_count": fragmented_packet_count,
                    "throughput_rps": trip,
                    "failure_rate": failure_rates.get((cell_name, rep_number)),
                }
                for container in CONTAINERS:
                    cpu_mean, cpu_max, mem_max, rx_max, tx_max = aggregate_container_stats(
                        load_container_stats(rep_dir, container)
                    )
                    row[f"{container}_cpu_pct_mean"] = cpu_mean
                    row[f"{container}_cpu_pct_max"] = cpu_max
                    row[f"{container}_mem_used_bytes_max"] = mem_max
                    row[f"{container}_net_rx_bytes_max"] = rx_max
                    row[f"{container}_net_tx_bytes_max"] = tx_max
                writer.writerow(row)
                rows_written += 1

    print(f"Wrote {rows_written} trial row(s) to {output_csv}")
    if skipped:
        print(f"Skipped {len(skipped)} trial(s):")
        for line in skipped:
            print(f"  {line}")


if __name__ == "__main__":
    main()
