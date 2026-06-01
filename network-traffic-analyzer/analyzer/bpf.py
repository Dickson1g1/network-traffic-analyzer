"""
BPF (Berkeley Packet Filter) string builder.

BPF expressions are compiled into bytecode and loaded into the kernel.
The kernel applies the filter to every packet before passing it to the
capture socket — packets that don't match are dropped at kernel level,
never reaching Python. This is orders of magnitude more efficient than
filtering in user space.

BPF syntax examples:
  "tcp"                     — all TCP packets
  "udp port 53"             — DNS queries
  "host 192.168.1.1"        — traffic to/from one host
  "tcp and port 443"        — HTTPS only
  "not port 22"             — exclude SSH
"""


def build_filter(
    protocol: str | None = None,
    host:     str | None = None,
    port:     int | None = None,
    exclude_ports: list[int] | None = None,
) -> str:
    """
    Build a BPF filter string from human-friendly parameters.

    Parameters
    ----------
    protocol : str | None
        'tcp', 'udp', 'icmp', 'arp', or None for all traffic.
    host : str | None
        IP address or hostname to filter (src or dst).
    port : int | None
        Port number to filter.
    exclude_ports : list[int] | None
        Ports to exclude from capture (e.g. [22] to hide SSH).

    Returns
    -------
    str
        A valid BPF filter string, or "" for no filtering.
    """
    parts = []

    if protocol:
        parts.append(protocol.lower())

    if host:
        parts.append(f"host {host}")

    if port:
        parts.append(f"port {port}")

    # Exclusions use BPF's 'not' operator
    if exclude_ports:
        for p in exclude_ports:
            parts.append(f"not port {p}")

    # Join with 'and' — all conditions must match
    return " and ".join(parts)


# Pre-built common filters as constants — useful for quick testing
FILTER_HTTP     = "tcp port 80 or tcp port 443"
FILTER_DNS      = "udp port 53"
FILTER_ALL_TCP  = "tcp"
FILTER_ALL_UDP  = "udp"
FILTER_ICMP     = "icmp"
FILTER_NO_SSH   = "not port 22"
