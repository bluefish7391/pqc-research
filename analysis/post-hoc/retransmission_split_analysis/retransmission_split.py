#!/usr/bin/env python3
"""Build the segments / retransmission-share / retransmitted-vs-clean table.

Usage: python3 retransmission_split.py RAW_COLLECTION_DIR FILTERED_BY_CELL_DIR
Needs tshark and pandas. Reads the files only; writes retx_split_per_trial.csv
and retx_split_table.csv in the current directory.
"""
import re
import subprocess
import sys
from io import StringIO
from pathlib import Path

import pandas as pd

NET = {"10": "B1", "50": "B2", "100": "B3", "200": "B4"}
FIELDS = ["tcp.stream", "tcp.flags.syn", "tcp.len", "tcp.analysis.retransmission",
          "tcp.analysis.out_of_order", "tcp.analysis.lost_segment"]

def loss_streams(pcap):
    """Return sets of stream ids: (SYN-phase retx, data-phase retx, other loss signs)."""
    cmd = ["tshark", "-r", str(pcap), "-Y",
           "tcp.analysis.retransmission || tcp.analysis.out_of_order || tcp.analysis.lost_segment",
           "-T", "fields", "-E", "header=y", "-E", "separator=,"]
    for f in FIELDS:
        cmd += ["-e", f]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    x = pd.read_csv(StringIO(out))
    retx = x["tcp.analysis.retransmission"].notna()
    syn = x["tcp.flags.syn"].astype(str).isin(["1", "True"])
    return (set(x.loc[retx & syn, "tcp.stream"]),
            set(x.loc[retx & ~syn & (x["tcp.len"] > 0), "tcp.stream"]),
            set(x.loc[~retx, "tcp.stream"]))

def main(raw_dir, filtered_dir):
    rows = []
    for path in sorted(Path(filtered_dir).glob("*/rep_*/pcap_stream_metrics.csv")):
        cell, rep = path.parts[-3], path.parts[-2].split("_")[1]
        kem, users, rtt = re.match(r"(\w+?)_u(\d+)_rtt(\d+)ms", cell).groups()
        s = pd.read_csv(path)
        syn, data, other = loss_streams(Path(raw_dir) / cell / f"{cell}_rep{rep}" / "capture.pcap")
        ids = s["pcap_stream_id"]
        groups = {
            "all": pd.Series(True, index=s.index),
            "clean": ~ids.isin(syn | data | other) & (s["retransmission_count"] == 0),
            "syn_retx": ids.isin(syn),
            "data_retx": ids.isin(data),      # a stream can be in both retx groups
        }
        row = {"kem": kem, "network": NET[rtt], "users": int(users), "rep": int(rep),
               "median_handshake_packets": s["handshake_packet_count"].median(),
               "share_any_retx": (s["retransmission_count"] > 0).mean(),
               "share_other_loss_sign_only": ids.isin(other - syn - data).mean()}
        for name, mask in groups.items():
            span = s.loc[mask, "stream_span_ms"]
            row[f"share_{name}"] = mask.mean()
            row[f"p50_{name}"] = span.quantile(0.50)
            row[f"p95_{name}"] = span.quantile(0.95)
        rows.append(row)
        print(cell, rep)
    if not rows:
        sys.exit("No pcap_stream_metrics.csv files found")
    t = pd.DataFrame(rows)
    t.to_csv("retx_split_per_trial.csv", index=False)
    table = t.drop(columns=["users", "rep"]).groupby(["network", "kem"]).mean()
    table.to_csv("retx_split_table.csv")
    print(table.T.round(3).to_string())

if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
