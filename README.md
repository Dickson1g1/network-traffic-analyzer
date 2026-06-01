```
 ███╗   ██╗███████╗████████╗██╗    ██╗ ██████╗ ██████╗ ██╗  ██╗
 ████╗  ██║██╔════╝╚══██╔══╝██║    ██║██╔═══██╗██╔══██╗██║ ██╔╝
 ██╔██╗ ██║█████╗     ██║   ██║ █╗ ██║██║   ██║██████╔╝█████╔╝ 
 ██║╚██╗██║██╔══╝     ██║   ██║███╗██║██║   ██║██╔══██╗██╔═██╗ 
 ██║ ╚████║███████╗   ██║   ╚███╔███╔╝╚██████╔╝██║  ██║██║  ██╗
 ╚═╝  ╚═══╝╚══════╝   ╚═╝    ╚══╝╚══╝  ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝

 ████████╗██████╗  █████╗ ███████╗███████╗██╗ ██████╗
 ╚══██╔══╝██╔══██╗██╔══██╗██╔════╝██╔════╝██║██╔════╝
    ██║   ██████╔╝███████║█████╗  █████╗  ██║██║     
    ██║   ██╔══██╗██╔══██║██╔══╝  ██╔══╝  ██║██║     
    ██║   ██║  ██║██║  ██║██║     ██║     ██║╚██████╗
    ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝     ╚═╝     ╚═╝ ╚═════╝

  █████╗ ███╗   ██╗ █████╗ ██╗  ██╗   ██╗███████╗███████╗██████╗ 
 ██╔══██╗████╗  ██║██╔══██╗██║  ╚██╗ ██╔╝╚════██║██╔════╝██╔══██╗
 ███████║██╔██╗ ██║███████║██║   ╚████╔╝     ██╔╝█████╗  ██████╔╝
 ██╔══██║██║╚██╗██║██╔══██║██║    ╚██╔╝     ██╔╝ ██╔══╝  ██╔══██╗
 ██║  ██║██║ ╚████║██║  ██║███████╗██║      ██║  ███████╗██║  ██║
 ╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝╚══════╝╚═╝      ╚═╝  ╚══════╝╚═╝  ╚═╝

   packet capture · protocol analysis · real-time stats · python & c++
```

# network-traffic-analyzer

> Two implementations of the same real-time network traffic analyzer —
> one in Python, one in C++. Both capture packets at the kernel level,
> parse protocol headers, and display live statistics. Built to learn
> packet capture, producer-consumer threading, and TUI design.

---

## What it does

`network-traffic-analyzer` opens a raw packet socket on your network
interface, applies a BPF filter in the kernel, and feeds every matching
packet into a thread-safe statistics engine. A live terminal dashboard
updates every second showing protocol distribution, top source IPs, top
destination ports, TCP flag counts, and throughput rates.

```
╭── NET-ANALYZER  uptime 42s  18,432 pkts  24.3 MB  312 pps  4.1 MB/s ──╮
│                                                                          │
│  Protocols           Top Source IPs        Top Dst Ports                │
│  ─────────────────   ──────────────────    ─────────────────            │
│  TCP     14,201 77%  192.168.1.1  8,421    443    12,100                │
│  UDP      3,102 17%  10.0.0.5     2,011    80      2,800                │
│  ICMP       901  5%  172.16.0.2   1,200    53      1,902                │
│  ARP        228  1%  192.168.1.42   800    22        430                │
│                                                                          │
╰──────────────────────────────────────────────────────────────────────────╯
```

---

## Implementations

| | Python | C++ |
|---|---|---|
| **Capture library** | Scapy | libpcap |
| **TUI library** | Rich (Live) | FTXUI |
| **Threading model** | Producer-consumer with `threading.Lock` | `std::thread` + `std::mutex` |
| **Packet parser** | Scapy layer indexing | Polymorphic class hierarchy |
| **Filter builder** | BPF string builder module | Raw BPF string via `-f` flag |
| **Chart export** | Matplotlib PNG | — |
| **C++ standard** | — | C++20 |

---

## Features

### Both implementations
- **Kernel-level BPF filtering** — filters run as bytecode inside the
  kernel before packets reach user space; handles gigabit traffic without
  CPU saturation
- **Real-time protocol breakdown** — TCP, UDP, ICMP, ARP with percentage
  share of total traffic
- **Top source IPs** — ranked by packet count, updated live
- **Top destination ports** — identify dominant services at a glance
- **TCP flag analysis** — SYN, ACK, FIN, RST counts (useful for detecting
  port scans and connection storms)
- **Rolling throughput rates** — packets-per-second and bytes-per-second
  calculated over a 1-second sliding window
- **Interface selection** — specify any network interface or capture all

### Python only
- **BPF filter builder** — construct filters from `--protocol`, `--host`,
  `--port`, `--no-ssh` flags without writing BPF syntax
- **Matplotlib chart export** — save protocol pie chart and top-ports bar
  chart as PNG files on exit (`--charts`)

### C++ only
- **Polymorphic IP parser** — `Packet` base class with `TcpPacket`,
  `UdpPacket`, `IcmpPacket` subclasses; type-safe via `dynamic_cast`
- **FTXUI interactive TUI** — full-screen terminal UI with keyboard
  navigation; press `q` to exit cleanly
- **Promiscuous mode** — captures all frames on the wire, not just
  traffic addressed to this host

---

## Requirements

### Python
- Python 3.10+
- `scapy` — packet capture and protocol parsing
- `rich` — live terminal dashboard
- `matplotlib` — chart export (optional)
- Root / `CAP_NET_RAW` capability

```bash
pip install scapy rich matplotlib
```

### C++
- GCC 10+ or Clang 12+ (C++20)
- CMake 3.20+
- `libpcap-dev`
- FTXUI (cloned from GitHub — see setup)
- Root / `CAP_NET_RAW` capability

```bash
sudo apt install build-essential cmake libpcap-dev
```

---

## Installation

### Python

```bash
git clone https://github.com/Dickson1g1/network-traffic-analyzer.git
cd network-traffic-analyzer/python
python3 -m venv .venv && source .venv/bin/activate
pip install scapy rich matplotlib
chmod +x run.py
```

### C++

```bash
cd network-traffic-analyzer/cpp
git clone https://github.com/ArthurSonzogni/FTXUI
cmake -S FTXUI -B FTXUI/build -DFTXUI_BUILD_EXAMPLES=OFF
cmake --build FTXUI/build -j$(nproc)
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j$(nproc)
```

---

## Usage

### Python

```bash
# Capture on all interfaces (requires sudo)
sudo .venv/bin/python run.py

# Specific interface + protocol filter
sudo .venv/bin/python run.py -i eth0 --protocol tcp

# Filter by host and port, hide SSH
sudo .venv/bin/python run.py --host 192.168.1.1 --port 443 --no-ssh

# Export charts on exit
sudo .venv/bin/python run.py --charts --chart-dir ./output

# Grant capability so sudo isn't needed every time
sudo setcap cap_net_raw+eip .venv/bin/python3
.venv/bin/python run.py
```

### C++

```bash
# Capture on default interface
sudo ./build/net_analyzer

# Specific interface with BPF filter
sudo ./build/net_analyzer -i eth0 -f "tcp port 443"

# Exclude SSH traffic
sudo ./build/net_analyzer -i wlan0 -f "not port 22"

# Press 'q' or Ctrl-C to exit
```

---

## How BPF filtering works

BPF (Berkeley Packet Filter) expressions are compiled into bytecode and
loaded into the Linux kernel. The kernel evaluates the filter against
every packet at the network driver level — packets that don't match are
dropped before they ever reach user space. This means the tool uses
minimal CPU even on busy networks because Python/C++ only sees the
traffic you asked for.

Common BPF expressions:
```
tcp                          # all TCP
udp port 53                  # DNS only
host 192.168.1.1             # one host
tcp and port 443             # HTTPS
not port 22                  # exclude SSH
src net 10.0.0.0/8           # specific subnet
```

---

## Project structure

```
network-traffic-analyzer/
├── python/
│   ├── analyzer/
│   │   ├── bpf.py           # BPF filter string builder
│   │   ├── capture.py       # Scapy sniffer daemon thread
│   │   ├── parser.py        # Protocol header parser
│   │   ├── stats.py         # Thread-safe statistics engine
│   │   ├── display.py       # Rich Live TUI dashboard
│   │   └── chart.py         # Matplotlib chart export
│   └── run.py               # CLI entry point
└── cpp/
    ├── CMakeLists.txt
    ├── src/
    │   ├── main.cpp          # CLI entry point
    │   ├── packet.hpp/cpp    # Polymorphic packet hierarchy
    │   ├── stats.hpp/cpp     # Mutex-protected stats engine
    │   ├── capture.hpp/cpp   # libpcap capture thread
    │   └── tui.hpp/cpp       # FTXUI interactive display
    └── FTXUI/                # TUI library (cloned)
```

---

## Concepts covered

- Raw packet capture via AF_PACKET sockets (Linux)
- BPF kernel-level filtering — `pcap_compile` / `pcap_setfilter`
- Ethernet, IP, TCP, UDP, ICMP header parsing by hand
- Producer-consumer threading with `threading.Lock` (Python) and `std::mutex` (C++)
- Rolling window rate calculation with `collections.deque` / `std::deque`
- Scapy layer indexing API and packet dissection
- C++ polymorphism — virtual dispatch and `dynamic_cast`
- RAII mutex locking with `std::lock_guard`
- Rich `Live` context manager for flicker-free TUI updates
- FTXUI reactive component model for C++ terminal UIs
- Matplotlib non-interactive `Agg` backend for headless chart export

---

## Legal notice

Only capture traffic on networks you own or have explicit permission to
monitor. Promiscuous mode captures all traffic on the wire — use
responsibly. Unauthorized interception of network traffic may violate
laws in your jurisdiction.

---

## License

MIT — do whatever you want, attribution appreciated.
