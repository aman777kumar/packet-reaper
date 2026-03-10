import queue
import threading
import time
from typing import List
from .storage import Storage
from utils.oui import OUILookup
from scapy.layers.inet import IP
from scapy.layers.l2 import Ether

class Analyzer:
    def __init__(self, packet_queue: queue.Queue, storage: Storage, config: dict, pcap_done_event: threading.Event = None, queue_drained_event: threading.Event = None):
        self.packet_queue = packet_queue
        self.storage = storage
        self.config = config
        self.pcap_done_event = pcap_done_event
        self.queue_drained_event = queue_drained_event
        
        self.is_running = False
        self._thread = None
        self.detectors = []
        
        # Deduplication tracking: (type, src) -> last_alert_time
        self.alert_cooldowns = {}
        # Cooldown period in seconds (deduplication window)
        self.dedup_window = 30.0 
        
        self.oui_lookup = OUILookup()
        
    def add_detector(self, detector):
        self.detectors.append(detector)

    def _analyzer_loop(self):
        while self.is_running:
            try:
                pkt = self.packet_queue.get(timeout=0.1)
                self._process_packet(pkt)
                self.packet_queue.task_done()
            except queue.Empty:
                if (self.pcap_done_event and 
                    self.pcap_done_event.is_set() and 
                    self.packet_queue.empty()):
                    if self.queue_drained_event:
                        self.queue_drained_event.set()
                continue

    def _process_packet(self, pkt):
        # Ensure pkt has time
        pkt_time = float(pkt.time) if hasattr(pkt, 'time') else time.time()
        
        # Basic host tracking for any IP packet
        if IP in pkt and Ether in pkt:
            src_ip = pkt[IP].src
            src_mac = pkt[Ether].src
            vendor = self.oui_lookup.lookup(src_mac)
            self.storage.update_host(src_ip, src_mac, vendor, pkt_time)

        # Run detectors
        for detector in self.detectors:
            try:
                alerts = detector.process(pkt)
                if not alerts:
                    continue
                
                # Detectors can return a list of alerts or a single dict
                if isinstance(alerts, dict):
                    alerts = [alerts]
                    
                for alert in alerts:
                    self._handle_alert(alert, pkt_time)
            except Exception as e:
                print(f"[Analyzer Error in {detector.__class__.__name__}] {e}")

    def _handle_alert(self, alert: dict, current_time: float):
        # Deduplication
        alert_type = alert.get('type')
        src = alert.get('src')
        key = (alert_type, src)
        
        last_time = self.alert_cooldowns.get(key, 0)
        if current_time - last_time < self.dedup_window:
            return  # Skip if within cooldown window
            
        self.alert_cooldowns[key] = current_time
        
        # Log to DB
        self.storage.log_alert(
            ts=current_time,
            level=alert.get('level', 'INFO'),
            alert_type=alert_type,
            src=src,
            dst=alert.get('dst', ''),
            detail=alert.get('detail', '')
        )

    def start(self):
        self.is_running = True
        self._thread = threading.Thread(target=self._analyzer_loop, daemon=True)
        self._thread.start()

    def stop(self):
        self.is_running = False
        if self._thread:
            self._thread.join(timeout=2.0)
