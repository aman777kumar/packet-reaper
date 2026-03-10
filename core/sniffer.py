from scapy.all import sniff
from scapy.utils import PcapReader
import queue
import threading
import time

class Sniffer:
    def __init__(self, packet_queue: queue.Queue, interface: str = None, pcap_file: str = None, bpf_filter: str = None, pcap_done_event: threading.Event = None):
        self.packet_queue = packet_queue
        self.interface = interface
        self.pcap_file = pcap_file
        self.bpf_filter = bpf_filter
        self.pcap_done_event = pcap_done_event
        
        self.is_running = False
        self.packet_count = 0
        self.drop_count = 0
        self.start_time = 0
        self._thread = None

    def _packet_handler(self, pkt):
        if not self.is_running:
            return
            
        self.packet_count += 1
        try:
            # maxsize is configured on the queue itself
            self.packet_queue.put_nowait(pkt)
        except queue.Full:
            self.drop_count += 1

    def _sniff_loop(self):
        self.start_time = time.time()
        try:
            if self.pcap_file:
                # Offline replay
                with PcapReader(self.pcap_file) as pcap_reader:
                    for pkt in pcap_reader:
                        if not self.is_running:
                            break
                        try:
                            # Block if queue is full during PCAP replay, rather than dropping heavily
                            self.packet_queue.put(pkt, timeout=1.0)
                            self.packet_count += 1
                        except queue.Full:
                            self.drop_count += 1
            else:
                # Live capture
                sniff(
                    iface=self.interface,
                    prn=self._packet_handler,
                    store=False,
                    filter=self.bpf_filter,
                    stop_filter=lambda x: not self.is_running
                )
        except Exception as e:
            print(f"[Sniffer Error] {e}")
        finally:
            self.is_running = False
            if self.pcap_file and self.pcap_done_event:
                self.pcap_done_event.set()

    def start(self):
        self.is_running = True
        self._thread = threading.Thread(target=self._sniff_loop, daemon=True)
        self._thread.start()

    def stop(self):
        self.is_running = False
        if self._thread:
            # Pcap might be blocking
            self._thread.join(timeout=2.0)
            
    @property
    def packets_per_sec(self) -> float:
        if self.start_time == 0:
            return 0.0
        elapsed = time.time() - self.start_time
        if elapsed <= 0:
            return 0.0
        return self.packet_count / elapsed
