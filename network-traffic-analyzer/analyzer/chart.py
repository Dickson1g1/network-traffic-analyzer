"""Matplotlib chart export — saves protocol breakdown and packet rate PNG."""

import matplotlib
matplotlib.use("Agg")   # non-interactive backend — no display required
import matplotlib.pyplot as plt
from pathlib import Path
from .stats import StatsSnapshot


def export_charts(snap: StatsSnapshot, out_dir: Path = Path(".")) -> list[Path]:
    """Export protocol pie chart and top-ports bar chart as PNG files."""
    out_dir.mkdir(exist_ok=True)
    saved = []

    # Protocol distribution pie chart
    if snap.protocol_counts:
        fig, ax = plt.subplots(figsize=(6, 6))
        ax.pie(
            snap.protocol_counts.values(),
            labels=snap.protocol_counts.keys(),
            autopct="%1.1f%%",
            startangle=140,
        )
        ax.set_title(f"Protocol Distribution\n({snap.total_packets} packets)")
        path = out_dir / "protocol_pie.png"
        fig.savefig(path, dpi=150, bbox_inches="tight")
        plt.close(fig)
        saved.append(path)

    # Top destination ports bar chart
    if snap.top_dst_ports:
        ports, counts = zip(*snap.top_dst_ports)
        fig, ax = plt.subplots(figsize=(8, 4))
        ax.bar([str(p) for p in ports], counts, color="steelblue")
        ax.set_xlabel("Destination Port")
        ax.set_ylabel("Packet Count")
        ax.set_title("Top Destination Ports")
        path = out_dir / "top_ports.png"
        fig.savefig(path, dpi=150, bbox_inches="tight")
        plt.close(fig)
        saved.append(path)

    return saved
