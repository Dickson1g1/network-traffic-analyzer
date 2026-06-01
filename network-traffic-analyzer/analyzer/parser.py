"""
Protocol header parser.

Scapy represents packets as layered objects. Each layer (Ethernet, IP,
TCP, UDP, etc.) is accessible by indexing: pkt[IP], pkt[TCP], etc.
We extract the fields we care about and return a flat ParsedPacket dict
so the rest of the code never needs to import scapy directly.

Protocol stack for a typical web request:
  Ethernet  → IP  → TCP  → HTTP
  Layer 2      L3    L4     L7

We parse up to Layer 4 (transport layer). Layer 7 (application) content
is intentionally not decoded to avoid logging sensitive payload data.
"""

from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class ParsedPacket:
    """Flat representation of a captured packet's headers."""
    timestamp:    datetime
    src_ip:       str = ""
    dst_ip:       str = ""
    src_port:     int = 0
    dst_port:     int = 0
    protocol:     str = "OTHER"   # TCP / UDP / ICMP / ARP / OTHER
    length:       int = 0
    ttl:          int = 0
    flags:        str = ""        # TCP flags: SYN, ACK, FIN, RST, PSH, URG
    icmp_type:    int = -1        # ICMP type code (-1 if not ICMP)


def parse_packet(pkt) -> ParsedPacket | None:
    """
    Parse a Scapy packet object into a ParsedPacket.

    Returns None for packets we can't meaningfully parse (e.g. raw Ethernet
    frames with unknown EtherType that Scapy can't decode).
    """
    # Import Scapy layers here (not at module level) so parser.py can be
    # imported and unit-tested without Scapy installed.
    try:
        from scapy.layers.inet import IP, TCP, UDP, ICMP
        from scapy.layers.l2  import ARP
    except ImportError:
        return None

    parsed = ParsedPacket(timestamp=datetime.now())
    parsed.length = len(pkt)

    # --- IP layer ---
    if pkt.haslayer(IP):
        ip = pkt[IP]
        parsed.src_ip = ip.src
        parsed.dst_ip = ip.dst
        parsed.ttl    = ip.ttl

        # --- TCP layer ---
        if pkt.haslayer(TCP):
            tcp = pkt[TCP]
            parsed.src_port = tcp.sport
            parsed.dst_port = tcp.dport
            parsed.protocol = "TCP"
            # Decode the TCP flags bitmask into human-readable letters
            # Scapy stores flags as a FlagValue object; str() gives "SA", "F", etc.
            parsed.flags = str(tcp.flags)

        # --- UDP layer ---
        elif pkt.haslayer(UDP):
            udp = pkt[UDP]
            parsed.src_port = udp.sport
            parsed.dst_port = udp.dport
            parsed.protocol = "UDP"

        # --- ICMP layer ---
        elif pkt.haslayer(ICMP):
            parsed.protocol  = "ICMP"
            parsed.icmp_type = pkt[ICMP].type

    # --- ARP (no IP layer) ---
    elif pkt.haslayer(ARP):
        arp = pkt[ARP]
        parsed.src_ip   = arp.psrc
        parsed.dst_ip   = arp.pdst
        parsed.protocol = "ARP"

    return parsed
