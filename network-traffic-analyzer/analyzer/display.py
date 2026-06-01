"""
Rich Live TUI — refreshes stats on screen every second.

Rich's Live context manager redraws a renderable on a fixed interval
without clearing the entire terminal. It uses ANSI escape codes to move
the cursor and overwrite previous output — giving the appearance of a
live-updating dashboard without flickering.
"""

import time
from rich.console import Console
from rich.live    import Live
from rich.table   import Table
from rich.panel   import Panel
from rich.columns import Columns
from rich.text    import Text
from rich         import box
from .stats import StatsEngine, StatsSnapshot

console = Console()


def _fmt_bytes(n: float) -> str:
    """Format byte counts as human-readable strings (KB, MB, GB)."""
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"


def _build_display(snap: StatsSnapshot):
    """Build the Rich renderable from a stats snapshot."""

    # --- Header panel ---
    header = Text.assemble(
        ("NET-ANALYZER  ", "bold cyan"),
        (f"uptime {snap.elapsed_seconds:.0f}s  ", "dim"),
        (f"{snap.total_packets:,} pkts  ", "bold"),
        (f"{_fmt_bytes(snap.total_bytes)}  ", "dim"),
        (f"{snap.packets_per_sec:.0f} pps  ", "bold green"),
        (f"{_fmt_bytes(snap.bytes_per_sec)}/s", "green"),
    )

    # --- Protocol breakdown table ---
    proto_table = Table(box=box.SIMPLE, show_header=True,
                        header_style="bold", title="Protocols")
    proto_table.add_column("Protocol", width=10)
    proto_table.add_column("Packets",  justify="right")
    proto_table.add_column("Share",    justify="right")
    total = max(snap.total_packets, 1)

    color_map = {"TCP":"cyan","UDP":"yellow","ICMP":"magenta","ARP":"green"}
    for proto, count in sorted(snap.protocol_counts.items(),
                                key=lambda x: -x[1]):
        pct   = count / total * 100
        color = color_map.get(proto, "white")
        proto_table.add_row(
            Text(proto, style=f"bold {color}"),
            f"{count:,}",
            f"{pct:.1f}%",
        )

    # --- Top IPs table ---
    ip_table = Table(box=box.SIMPLE, show_header=True,
                     header_style="bold", title="Top Source IPs")
    ip_table.add_column("IP Address",  min_width=18)
    ip_table.add_column("Packets",     justify="right")
    for ip, count in snap.top_src_ips[:8]:
        ip_table.add_row(ip, f"{count:,}")

    # --- Top ports table ---
    port_table = Table(box=box.SIMPLE, show_header=True,
                       header_style="bold", title="Top Dst Ports")
    port_table.add_column("Port",    width=8)
    port_table.add_column("Packets", justify="right")
    for port, count in snap.top_dst_ports[:8]:
        port_table.add_row(str(port), f"{count:,}")

    return Panel(
        Columns([proto_table, ip_table, port_table], equal=True, expand=True),
        title=header,
        border_style="dim",
    )


def run_display(engine: StatsEngine, refresh_rate: float = 1.0) -> None:
    """
    Run the live display loop. Blocks until Ctrl-C.
    Rich's Live context handles terminal cleanup on exit.
    """
    with Live(console=console, refresh_per_second=4, screen=False) as live:
        try:
            while True:
                snap = engine.snapshot()
                live.update(_build_display(snap))
                time.sleep(refresh_rate)
        except KeyboardInterrupt:
            pass   # clean exit on Ctrl-C
