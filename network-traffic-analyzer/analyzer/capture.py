"""
Scapy packet capture running in a background daemon thread.

Why a separate thread?
  Scapy's sniff() blocks indefinitely. Running it in a daemon thread
  lets the main thread drive the Rich live display without blocking.
  The thread is marked daemon=True so it exits when the main thread exits
  — no cleanup needed.

Scapy internals:
  sniff() opens a raw socket, applies the BPF filter at the kernel level,
  and calls prn() for every matching packet. On Linux this uses AF_PACKET
  sockets which require CAP_NET_RAW (root or sudo).
"""

import threading
from .parser import parse_packet
from .stats  import StatsEngine


class CaptureThread:
    """
    Wraps Scapy's sniff() in a daemon thread.
    Parsed packets are immediately fed to the StatsEngine.
    """

    def __init__(self, engine: StatsEngine,
                 iface: str | None = None,
                 bpf_filter: str = ""):
        """
        Parameters
        ----------
        engine : StatsEngine
            The shared statistics engine to feed packets into.
        iface : str | None
            Network interface to capture on (e.g. "eth0", "wlan0").
            None = capture on all interfaces.
        bpf_filter : str
            BPF filter string. "" = capture everything.
        """
        self.engine     = engine
        self.iface      = iface
        self.bpf_filter = bpf_filter
        self._stop_evt  = threading.Event()
        self._thread    = threading.Thread(
            target=self._run,
            daemon=True,          # exits automatically with the main process
            name="capture-thread",
        )

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        """Signal the sniffer to stop. Non-blocking — the thread may run
        for one more packet before it notices the stop event."""
        self._stop_evt.set()

    def _run(self) -> None:
        """
        Main capture loop. Runs in the background thread.
        Scapy's stop_filter callback is checked after every packet —
        when it returns True, sniff() exits cleanly.
        """
        from scapy.all import sniff

        sniff(
            iface=self.iface or None,
            filter=self.bpf_filter or None,
            prn=self._on_packet,
            store=False,             # don't buffer packets in memory — we process live
            stop_filter=lambda _: self._stop_evt.is_set(),
        )

    def _on_packet(self, pkt) -> None:
        """Called by Scapy for every captured packet. Keep this fast."""
        parsed = parse_packet(pkt)
        if parsed:
            self.engine.update(parsed)
