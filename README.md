# 🕷️ Packet-Reaper

Packet-Reaper is a terminal-based network traffic analyzer built in Python using Scapy. It passively sniffs live network traffic and actively detects threats such as port scans, ARP spoofing, and traffic anomalies—all displayed in a rich, real-time terminal UI.

## Features
- **Port Scan Detection**: Detects SYN, FIN, XMAS, NULL, and UDP scans.
- **ARP Spoofing Detection**: Monitors IP-MAC bindings and detects spoofing/poisoning, gratuitous ARPs, and floods.
- **Traffic Anomalies**: Identifies ICMP floods, unusual protocols, long DNS queries, and potential beaconing behavior.
- **Real-Time Terminal UI**: Powered by `rich`, featuring live stats, recent alerts, top talkers, and a host table.
- **Offline Analysis**: Support for parsing saved PCAP files.
- **Data Export**: Outputs captures and alerts to JSON and CSV formats.

## Disclaimer
**For Authorized Network Testing Only.** Ensure you have explicit permission to monitor the network interface you run this tool on. The developers assume no liability for misuse.

## Installation

1. Clone the repository.
2. Install the requirements:
   ```bash
   pip install -r requirements.txt
   ```
   *Note: On some systems, `scapy` requires installing `libpcap` (Linux/macOS) or Npcap (Windows).*

## Usage

### Discover Interfaces
List all available network interfaces on your system:
```bash
python main.py --list-interfaces
```

### Live Capture
Run Packet-Reaper on a specific interface. **Requires root/administrator privileges.**
```bash
sudo python main.py --interface eth0
```

### Offline Analysis (PCAP)
Analyze a previously captured pcap file (root not required):
```bash
python main.py --pcap capture.pcap
```

### CLI Arguments
- `--interface <iface>`: Network interface to sniff on.
- `--pcap <file>`: Offline pcap file to analyze.
- `--filter <bpf>`: Apply a BPF filter (e.g., `"tcp port 80"`).
- `--output <prefix>`: Prefix for exported JSON/CSV files (default: `packet_reaper`).
- `--verbose`: Enable verbose printing to standard output if UI is disabled.
- `--no-ui`: Disable the Rich terminal UI.
- `--config <file>`: Path to a custom config file (default: `config.ini`).
- `--list-interfaces`: Discover available network interface names.

## Configuration
Thresholds can be customized in `config.ini`:
```ini
[port_scan]
syn_threshold = 20
window_seconds = 10
udp_threshold = 30

[arp]
arp_flood_threshold = 50

[anomaly]
icmp_flood_threshold = 100
volume_spike_multiplier = 3
beacon_jitter_percent = 10

[output]
log_file = packet_reaper.log
db_file = packet_reaper.db
export_on_exit = true
```

## Running Tests
To run the automated test suite, use `pytest`:
```bash
pytest tests/
```
