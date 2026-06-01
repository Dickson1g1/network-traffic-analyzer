"""
Thread-safe statistics engine.

The capture thread (producer) calls update() continuously.
The display thread (consumer) calls snapshot() to read stats.
Both run concurrently — a threading.Lock prevents data races.

Producer-consumer pattern:
  Producer thread: reads packets from kernel → parses → calls update()
  Consumer thread: wakes every N seconds → calls snapshot() → renders

Using a Lock (not RLock) because we never re-enter from the same thread.
Using collections.Counter for protocol/port/host counts because it
handles missing keys gracefully (returns 0 for unseen keys).
"""

import threading
from collections import Counter, deque
from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class StatsSnapshot:
    """Immutable snapshot of statistics at one point in time — safe to read without a lock."""
    total_packets:    int
    total_bytes:      int
    packets_per_sec:  float
    bytes_per_sec:    float
    protocol_counts:  dict      # {"TCP": 1234, "UDP": 567, ...}
    top_src_ips:      list      # [(ip, count), ...] sorted by count desc
    top_dst_ports:    list      # [(port, count), ...]
    tcp_flags:        dict      # {"SYN": 12, "ACK": 890, ...}
    start_time:       datetime
    elapsed_seconds:  float


class StatsEngine:
    """
    Accumulates packet statistics with thread-safe read/write access.
    All mutation goes through update(); all reads go through snapshot().
    """

    def __init__(self):
        self._lock = threading.Lock()   # protects all mutable state below

        self._total_packets   = 0
        self._total_bytes     = 0
        self._protocol_counts = Counter()
        self._src_ip_counts   = Counter()
        self._dst_port_counts = Counter()
        self._tcp_flag_counts = Counter()
        self._start_time      = datetime.now()

        # Rolling window for packets-per-second calculation.
        # deque with maxlen automatically evicts old entries.
        # We store (timestamp, byte_count) tuples for the last 60 seconds.
        self._window: deque = deque(maxlen=600)  # 600 × 0.1s = 60s window

    def update(self, pkt) -> None:
        """
        Record one parsed packet. Called from the capture thread.
        Acquires the lock briefly — designed to be fast.
        """
        with self._lock:
            self._total_packets += 1
            self._total_bytes   += pkt.length
            self._protocol_counts[pkt.protocol] += 1

            if pkt.src_ip:
                self._src_ip_counts[pkt.src_ip] += 1
            if pkt.dst_port:
                self._dst_port_counts[pkt.dst_port] += 1

            # Count individual TCP flag letters (S=SYN, A=ACK, F=FIN, R=RST)
            for flag_char in pkt.flags:
                self._tcp_flag_counts[flag_char] += 1

            self._window.append((datetime.now(), pkt.length))

    def snapshot(self) -> StatsSnapshot:
        """
        Return an immutable copy of current stats. Called from the display thread.
        Holds the lock only long enough to copy data.
        """
        with self._lock:
            now     = datetime.now()
            elapsed = (now - self._start_time).total_seconds()

            # Calculate rates over the last 1 second of the rolling window
            one_sec_ago  = now.timestamp() - 1.0
            recent       = [(ts, b) for ts, b in self._window
                            if ts.timestamp() > one_sec_ago]
            pps = len(recent)
            bps = sum(b for _, b in recent)

            return StatsSnapshot(
                total_packets    = self._total_packets,
                total_bytes      = self._total_bytes,
                packets_per_sec  = pps,
                bytes_per_sec    = bps,
                protocol_counts  = dict(self._protocol_counts),
                top_src_ips      = self._src_ip_counts.most_common(10),
                top_dst_ports    = self._dst_port_counts.most_common(10),
                tcp_flags        = dict(self._tcp_flag_counts),
                start_time       = self._start_time,
                elapsed_seconds  = elapsed,
            )
