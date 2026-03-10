import argparse
import configparser
import os
import sys
import queue
import threading
import time
from scapy.arch import get_if_list
try:
    from rich.console import Console
    has_rich = True
except ImportError:
    has_rich = False

from core.storage import Storage
from core.sniffer import Sniffer
from core.analyzer import Analyzer
from detectors.port_scan import PortScanDetector
from detectors.arp_spoof import ARPSpoofDetector
from detectors.anomaly import AnomalyDetector

def check_root():
    if os.name == 'nt':
        import ctypes
        try:
            return ctypes.windll.shell32.IsUserAnAdmin()
        except:
            return False
    else:
        return os.geteuid() == 0

def main():
    parser = argparse.ArgumentParser(description="Packet-Reaper: Terminal-based network traffic analyzer")
    parser.add_argument("--interface", help="Network interface to sniff on")
    parser.add_argument("--filter", help="BPF filter string")
    parser.add_argument("--output", help="Output file prefix for exports (default: packet_reaper)")
    parser.add_argument("--verbose", action="store_true", help="Enable verbose logging")
    parser.add_argument("--no-ui", action="store_true", help="Disable Rich terminal UI")
    parser.add_argument("--config", default="config.ini", help="Path to config file")
    parser.add_argument("--pcap", help="Offline pcap file to analyze")
    parser.add_argument("--list-interfaces", action="store_true", help="List available interfaces and exit")
    
    args = parser.parse_args()

    if args.list_interfaces:
        print("Available Interfaces:")
        for iface in get_if_list():
            print(f" - {iface}")
        sys.exit(0)

    # Root check unless using offline pcap
    if not args.pcap and not check_root():
        print("[!] Error: Packet-Reaper must be run as root/administrator to capture live traffic.")
        sys.exit(1)
        
    if not args.interface and not args.pcap:
        print("[!] Error: Must specify --interface or --pcap. Use --list-interfaces to discover interfaces.")
        sys.exit(1)

    # Load config
    config = configparser.ConfigParser()
    if os.path.exists(args.config):
        config.read(args.config)
    
    # Extract config sections as dicts
    port_scan_cfg = dict(config.items('port_scan')) if config.has_section('port_scan') else {}
    arp_cfg = dict(config.items('arp')) if config.has_section('arp') else {}
    anomaly_cfg = dict(config.items('anomaly')) if config.has_section('anomaly') else {}
    output_cfg = dict(config.items('output')) if config.has_section('output') else {}

    db_path = output_cfg.get('db_file', 'packet_reaper.db')
    out_prefix = args.output or "packet_reaper"

    # Initialize core
    packet_queue = queue.Queue(maxsize=10000)
    storage = Storage(db_path=db_path)
    
    pcap_done_event = threading.Event()
    queue_drained_event = threading.Event()
    
    sniffer = Sniffer(
        packet_queue=packet_queue,
        interface=args.interface,
        pcap_file=args.pcap,
        bpf_filter=args.filter,
        pcap_done_event=pcap_done_event if args.pcap else None
    )
    
    analyzer = Analyzer(
        packet_queue=packet_queue, 
        storage=storage, 
        config=config,
        pcap_done_event=pcap_done_event,
        queue_drained_event=queue_drained_event
    )
    
    # Add detectors
    analyzer.add_detector(PortScanDetector(port_scan_cfg))
    analyzer.add_detector(ARPSpoofDetector(arp_cfg))
    analyzer.add_detector(AnomalyDetector(anomaly_cfg))

    # Start threads
    analyzer.start()
    sniffer.start()

    # UI
    use_ui = has_rich and not args.no_ui
    dashboard = None

    if use_ui:
        from ui.dashboard import Dashboard
        dashboard = Dashboard(sniffer, storage)
        ui_thread = threading.Thread(target=dashboard.render_loop, daemon=True)
        ui_thread.start()
    else:
        print(f"[*] Packet-Reaper started. {'Offline pcap' if args.pcap else 'Live'} mode.")
        print("[*] Press Ctrl+C to stop.")

    try:
        if args.pcap:
            sniffer._thread.join()
            queue_drained_event.wait(timeout=30)
            
            if use_ui and dashboard:
                dashboard.pcap_done = True
                _exit_event = threading.Event()
                _exit_event.wait()
            else:
                print("\n[*] Sniffer stopped. Gathering final metrics...")
                
        else:
            while True:
                time.sleep(1)
                
    except KeyboardInterrupt:
        pass
    finally:
        if use_ui and dashboard:
            dashboard.stop()
            time.sleep(0.5) # Give UI a moment to clear
        print("\n[*] Shutting down Packet-Reaper...")
        sniffer.stop()
        analyzer.stop()
        
        # Save output
        print(f"[*] Processed {sniffer.packet_count} packets. Dropped {sniffer.drop_count}.")
        export_json = f"{out_prefix}.json"
        export_csv = f"{out_prefix}.csv"
        storage.export_json(export_json)
        storage.export_csv(export_csv)
        print(f"[*] Exported analysis to {export_json} and {export_csv}")
        print("[*] Done.")

if __name__ == "__main__":
    main()
