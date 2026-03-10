import collections
from typing import Dict, List, Optional
from scapy.layers.l2 import ARP

class ARPSpoofDetector:
    def __init__(self, config: dict):
        self.arp_flood_threshold = int(config.get('arp_flood_threshold', 50))
        self.window_seconds = 1.0
        
        self.ip_mac_map = {}
        self.arp_history = collections.defaultdict(lambda: collections.deque())

    def process(self, pkt) -> Optional[List[Dict]]:
        if not pkt.haslayer(ARP):
            return None
            
        arp = pkt[ARP]
        alerts = []
        pkt_time = float(pkt.time) if hasattr(pkt, 'time') else 0.0
        src_ip = arp.psrc
        src_mac = arp.hwsrc
        
        # ARP Flood check
        history = self.arp_history[src_ip]
        history.append(pkt_time)
        while history and pkt_time - history[0] > self.window_seconds:
            history.popleft()
            
        if len(history) > self.arp_flood_threshold:
            alerts.append({
                'level': 'WARNING',
                'type': 'ARP_FLOOD',
                'src': src_ip,
                'detail': f"ARP flood: {len(history)} pkts/sec"
            })
            history.clear()

        # ARP Reply
        if arp.op == 2:
            # Gratuitous ARP
            if arp.psrc == arp.pdst:
                alerts.append({
                    'level': 'WARNING',
                    'type': 'GRATUITOUS_ARP',
                    'src': src_ip,
                    'dst': arp.pdst,
                    'detail': "Gratuitous ARP detected"
                })
                
            # Spoofing check
            if src_ip in self.ip_mac_map:
                old_mac = self.ip_mac_map[src_ip]
                if old_mac != src_mac:
                    alerts.append({
                        'level': 'CRITICAL',
                        'type': 'ARP_SPOOF',
                        'src': src_ip,
                        'detail': f"ARP spoofing: {src_ip} was {old_mac} now {src_mac}"
                    })
            else:
                self.ip_mac_map[src_ip] = src_mac
                 
        return alerts
