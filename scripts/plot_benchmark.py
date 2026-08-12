#!/usr/bin/env python3
"""Two figures from results/benchmark.json: sequential-write latency
distribution, and the read-amplification curve -- GET latency rising
with the number of on-disk SSTables, then dropping back down right after
a compaction. The second one is the interesting one: it's the concrete,
measured reason compaction exists at all.

    python3 scripts/plot_benchmark.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parents[1]
RESULTS_PATH = ROOT / "results" / "benchmark.json"
FIGURES_DIR = ROOT / "figures"

COLOR_PRIMARY = "#0072B2"
COLOR_ACCENT = "#D55E00"
COLOR_SECONDARY = "#009E73"

plt.rcParams.update(
    {
        "font.size": 11,
        "axes.spines.top": False,
        "axes.spines.right": False,
        "axes.grid": True,
        "grid.alpha": 0.25,
        "grid.linewidth": 0.6,
        "figure.dpi": 150,
        "savefig.bbox": "tight",
    }
)


def main() -> None:
    with open(RESULTS_PATH) as f:
        data = json.load(f)

    seq = data["sequential_put"]
    fig, ax = plt.subplots(figsize=(6.0, 4.2))
    ax.hist(seq["raw_us"], bins=30, color=COLOR_PRIMARY, edgecolor="white", linewidth=0.4)
    ax.axvline(
        seq["p95_us"], color=COLOR_ACCENT, linewidth=1.5, linestyle="--", label=f"p95 = {seq['p95_us']:.1f} µs"
    )
    ax.set_xlabel("Latency per sequential PUT (µs) -- WAL append + fsync + skip-list insert")
    ax.set_ylabel(f"Writes (n={seq['n_ops']})")
    ax.set_title("Single-write latency")
    ax.legend(loc="upper right", frameon=False, fontsize=9)
    fig.savefig(FIGURES_DIR / "write_latency.svg")
    plt.close(fig)

    amp = data["read_amplification"]
    counts = amp["sstable_counts"]
    hit = amp["hit_latency_us"]
    miss = amp["miss_latency_us"]
    after = amp["after_compaction"]

    fig, ax = plt.subplots(figsize=(6.4, 4.4))
    ax.plot(counts, hit, color=COLOR_PRIMARY, marker="o", markersize=6, linewidth=2.0, label="GET hit (oldest table)")
    ax.plot(counts, miss, color=COLOR_ACCENT, marker="s", markersize=6, linewidth=2.0, label="GET miss (absent key)")
    ax.scatter(
        [after["num_tables"]],
        [after["hit_latency_us"]],
        color=COLOR_SECONDARY,
        marker="*",
        s=220,
        zorder=5,
        label=f"after compaction ({after['num_tables']} table)",
    )
    ax.scatter(
        [after["num_tables"]], [after["miss_latency_us"]], color=COLOR_SECONDARY, marker="*", s=220, zorder=5
    )
    ax.set_xlabel("Number of on-disk SSTables")
    ax.set_ylabel("Mean GET latency (µs)")
    ax.set_title("Read amplification grows with SSTable count, then compaction resets it")
    ax.legend(loc="upper left", frameon=False, fontsize=9)
    fig.savefig(FIGURES_DIR / "read_amplification.svg")
    plt.close(fig)

    print(f"Wrote {FIGURES_DIR / 'write_latency.svg'} and {FIGURES_DIR / 'read_amplification.svg'}")


if __name__ == "__main__":
    main()
