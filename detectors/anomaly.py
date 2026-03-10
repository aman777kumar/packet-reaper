import collections
from typing import Dict, List, Optional
from scapy.layers.inet import IP, ICMP, TCP, UDP
from scapy.layers.dns import DNS, DNSQR

class AnomalyDetector:
    def __init__(self, config: dict):
        self.icmp_flood_threshold = int(config.get('icmp_flood_threshold', 100))
        self.volume_spike_multiplier = float(config.get('volume_spike_multiplier', 3.0))
        self.beacon_jitter_percent = float(config.get('beacon_jitter_percent', 10.0))
        
        self.icmp_history = collections.defaultdict(lambda: collections.deque())
        
        # Simple volume tracking (pkts per second per IP) not fully implemented 
        # to avoid severe memory leaks, focusing on ICMP, protocol and beaconing 
        self.last_seen = {}
        self.interval_history = collections.defaultdict(lambda: collections.deque(maxlen=10))

    def process(self, pkt) -> Optional[List[Dict]]:
        alerts = []
        if not pkt.haslayer(IP):
            return alerts
            
        ip = pkt[IP]
        src = ip.src
        dst = ip.dst
        pkt_time = float(pkt.time) if hasattr(pkt, 'time') else 0.0
        
        # 1. ICMP Flood
        if pkt.haslayer(ICMP) and pkt[ICMP].type == 8: # Echo request
            history = self.icmp_history[src]
            history.append(pkt_time)
            while history and pkt_time - history[0] > 1.0:
                history.popleft()
            if len(history) > self.icmp_flood_threshold:
                alerts.append({
                    'level': 'WARNING',
                    'type': 'ICMP_FLOOD',
                    'src': src,
                    'dst': dst,
                    'detail': f"ICMP flood: {len(history)} pkts/sec"
                })
                history.clear()
                
        # 2. Protocol Anomaly (not TCP/UDP/ICMP/IGMP - 1, 2, 6, 17)
        if ip.proto not in (1, 2, 6, 17):
            alerts.append({
                'level': 'INFO',
                'type': 'PROTOCOL_ANOMALY',
                'src': src,
                'dst': dst,
                'detail': f"Uncommon IP protocol: {ip.proto}"
            })
            
        # 3. DNS Anomaly (Long queries)
        if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
            try:
                qname = pkt[DNSQR].qname.decode('utf-8', errors='ignore') if isinstance(pkt[DNSQR].qname, bytes) else str(pkt[DNSQR].qname)
                if len(qname) > 50:
                     alerts.append({
                         'level': 'INFO',
                         'type': 'DNS_ANOMALY',
                         'src': src,
                         'dst': dst,
                         'detail': f"Possible tunnel via DNS query ({len(qname)} chars)"
                     })
            except Exception:
                pass
                 
        # 4. Beacon Detection
        flow_key = f"{src}->{dst}"
        if pkt.haslayer(TCP) or pkt.haslayer(UDP):
            if flow_key in self.last_seen:
                interval = pkt_time - self.last_seen[flow_key]
                if interval > 1.0: # Only care about macroscopic beacons (>1s)
                    intervals = self.interval_history[flow_key]
                    intervals.append(interval)
                    if len(intervals) == 10:
                        avg_interval = sum(intervals) / 10
                        if avg_interval > 0:
                            variances = [abs(i - avg_interval)/avg_interval for i in intervals]
                            max_jitter = max(variances) * 100
                            if max_jitter < self.beacon_jitter_percent:
                                alerts.append({
                                    'level': 'INFO',
                                    'type': 'BEACONING',
                                    'src': src,
                                    'dst': dst,
                                    'detail': f"Beaconing: ~{avg_interval:.1f}s intervals, <{self.beacon_jitter_percent}% jitter"
                                })
                                intervals.clear() # Reset
            self.last_seen[flow_key] = pkt_time
            
        return alerts
