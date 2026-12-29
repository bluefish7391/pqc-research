#!/usr/bin/env python3
"""Build the segments / retransmission-share / retransmitted-vs-clean table.

Usage: python3 retransmission_split.py RAW_COLLECTION_DIR FILTERED_BY_CELL_DIR
Needs tshark and pandas. Reads the files only; writes retx_split_per_trial.csv
retx_split_table.csv, stream_flags.csv, reweight_per_trial.csv and
reweight_table.csv in the current directory.
"""
import re
import subprocess
import sys
from io import StringIO
from pathlib import Path

import numpy as np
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
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        sys.exit(f"tshark failed on {pcap}:\n{result.stderr}")
    out = result.stdout
    x = pd.read_csv(StringIO(out))
    retx = x["tcp.analysis.retransmission"].notna()
    syn = x["tcp.flags.syn"].astype(str).isin(["1", "True"])
    return (set(x.loc[retx & syn, "tcp.stream"]),
            set(x.loc[retx & ~syn & (x["tcp.len"] > 0), "tcp.stream"]),
            set(x.loc[~retx, "tcp.stream"]))

def weighted_quantile(values, weights, q):
    """Quantile where each stream counts in proportion to its weight.

    With equal weights this gives the same answer as pandas' default quantile.
    """
    order = np.argsort(values, kind="stable")
    v, w = values[order], weights[order]
    position = np.cumsum(w) - w
    return float(np.interp(q, position / position[-1], v))

def reweight(streams):
    """Give each trial the other group's flagged share, then recompute P95.

    The target share is the average over the other group's trials with the same
    network and load. Both directions are computed, because they can differ.
    """
    share = streams.groupby(["network", "users", "kem", "rep"])["flagged"].mean()
    target = share.groupby(["network", "users", "kem"]).mean()
    rows = []
    for (network, users, kem, rep), g in streams.groupby(["network", "users", "kem", "rep"]):
        other = "classical" if kem == "hybrid" else "hybrid"
        goal = target[(network, users, other)]
        own = g["flagged"].mean()
        flagged = g["flagged"].to_numpy()
        span = g["stream_span_ms"].to_numpy()
        new_p95 = np.nan                      # undefined if a needed group is empty
        if (own > 0 or goal == 0) and (own < 1 or goal == 1):
            weights = np.where(flagged, goal / own if own else 0.0,
                               (1 - goal) / (1 - own) if own < 1 else 0.0)
            new_p95 = weighted_quantile(span, weights, 0.95)
        rows.append({"network": network, "users": users, "kem": kem, "rep": rep,
                     "flagged_share": own, "target_share": goal,
                     "p95": weighted_quantile(span, np.ones(len(span)), 0.95),
                     "p95_reweighted": new_p95})
    t = pd.DataFrame(rows)
    t.to_csv("reweight_per_trial.csv", index=False)
    if t["p95_reweighted"].isna().any():
        print("WARNING: some trials could not be reweighted; see reweight_per_trial.csv")
    m = (t.dropna().groupby(["network", "kem"])[["flagged_share", "p95", "p95_reweighted"]]
          .mean())
    out = []
    for network in sorted(t["network"].unique()):
        if not {(network, "classical"), (network, "hybrid")} <= set(m.index):
            continue
        c, h = m.loc[(network, "classical")], m.loc[(network, "hybrid")]
        gap = h["p95"] - c["p95"]
        out.append({"network": network, "p95_gap": gap,
                    # hybrid moved to classical's share: how far its P95 drops
                    "explained_hybrid_to_classical": h["p95"] - h["p95_reweighted"],
                    # classical moved to hybrid's share: how far its P95 rises
                    "explained_classical_to_hybrid": c["p95_reweighted"] - c["p95"]})
    table = pd.DataFrame(out)
    table.to_csv("reweight_table.csv", index=False)
    print(table.round(1).to_string(index=False))

def main(raw_dir, filtered_dir):
    rows, streams = [], []
    for path in sorted(Path(filtered_dir).glob("*/rep_*/pcap_stream_metrics.csv")):
        cell, rep = path.parts[-3], path.parts[-2].split("_")[1]
        kem, users, rtt = re.match(r"(\w+?)_u(\d+)_rtt(\d+)ms", cell).groups()
        s = pd.read_csv(path)
        syn, data, other = loss_streams(Path(raw_dir) / cell / f"{cell}_rep{rep}" / "capture.pcap")
        ids = s["pcap_stream_id"]
        # "flagged" = any retransmission, out-of-order or lost-segment flag
        streams.append(pd.DataFrame({
            "kem": kem, "network": NET[rtt], "users": int(users), "rep": int(rep),
            "pcap_stream_id": ids, "stream_span_ms": s["stream_span_ms"],
            "flagged": ids.isin(syn | data | other) | (s["retransmission_count"] > 0),
            "syn_retx": ids.isin(syn), "data_retx": ids.isin(data)}))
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
    streams = pd.concat(streams, ignore_index=True)
    streams.to_csv("stream_flags.csv", index=False)
    reweight(streams)

if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])