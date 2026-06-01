#!/usr/bin/env python3
"""run.py — Network Traffic Analyzer CLI."""

import argparse
import sys
from pathlib import Path
from analyzer.bpf     import build_filter
from analyzer.stats   import StatsEngine
from analyzer.capture import CaptureThread
from analyzer.display import run_display
from analyzer.chart   import export_charts


def main() -> int:
    parser = argparse.ArgumentParser(prog="net-analyzer",
        description="Capture and analyze network traffic in real time.")
    parser.add_argument("-i", "--iface",    default=None,
        help="Network interface (e.g. eth0). Default: all interfaces.")
    parser.add_argument("-p", "--protocol", default=None,
        help="Filter by protocol: tcp, udp, icmp, arp")
    parser.add_argument("--host",   default=None, help="Filter by host IP")
    parser.add_argument("--port",   type=int, default=None, help="Filter by port")
    parser.add_argument("--no-ssh", action="store_true",
        help="Exclude SSH traffic (port 22)")
    parser.add_argument("--charts", action="store_true",
        help="Export PNG charts on exit")
    parser.add_argument("--chart-dir", type=Path, default=Path("charts"),
        help="Directory to save charts (default: ./charts)")
    args = parser.parse_args()

    bpf = build_filter(
        protocol      = args.protocol,
        host          = args.host,
        port          = args.port,
        exclude_ports = [22] if args.no_ssh else None,
    )

    if bpf:
        print(f"BPF filter: {bpf}")

    engine  = StatsEngine()
    capture = CaptureThread(engine, iface=args.iface, bpf_filter=bpf)

    print("Starting capture... (Ctrl-C to stop)")
    capture.start()

    try:
        run_display(engine)   # blocks until Ctrl-C
    finally:
        capture.stop()
        if args.charts:
            snap   = engine.snapshot()
            saved  = export_charts(snap, out_dir=args.chart_dir)
            for p in saved:
                print(f"Chart saved: {p}")

    return 0

if __name__ == "__main__":
    sys.exit(main())
