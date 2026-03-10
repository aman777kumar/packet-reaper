import collections
from typing import Dict, List, Optional
from scapy.layers.inet import TCP, UDP, IP

class PortScanDetector:
    def __init__(self, config: dict):
        self.syn_threshold = int(config.get('syn_threshold', 20))
        self.udp_threshold = int(config.get('udp_threshold', 30))
        self.window_seconds = int(config.get('window_seconds', 10))
        
        # State: ip -> deque of (timestamp, dst_port)
        self.syn_history = collections.defaultdict(lambda: collections.deque())
        self.udp_history = collections.defaultdict(lambda: collections.deque())

    def _clean_old(self, history: collections.deque, current_time: float):
        while history and current_time - history[0][0] > self.window_seconds:
            history.popleft()

    def process(self, pkt) -> Optional[List[Dict]]:
        alerts = []
        if not pkt.haslayer(IP):
            return alerts
            
        src = pkt[IP].src
        dst = pkt[IP].dst
        pkt_time = float(pkt.time) if hasattr(pkt, 'time') else 0.0
        
        if pkt.haslayer(TCP):
            tcp = pkt[TCP]
            flags = tcp.flags
            
            # SYN Scan (SYN set, ACK not set)
            if 'S' in flags and 'A' not in flags:
                history = self.syn_history[src]
                history.append((pkt_time, tcp.dport))
                self._clean_old(history, pkt_time)
                
                unique_ports = len(set(p for _, p in history))
                # UDP/SYN scans often target multiple ports on same host, or multiple hosts.
                # Threshold usually tracks unique dest ports hit by a single source.
                if unique_ports > self.syn_threshold:
                    alerts.append({
                        'level': 'CRITICAL',
                        'type': 'PORT_SCAN',
                        'src': src,
                        'dst': dst,
                        'detail': f"SYN scan: {unique_ports} ports in {self.window_seconds}s"
                    })
                    history.clear()
            
            # FIN Scan
            elif flags == 'F':
                alerts.append({
                    'level': 'WARNING',
                    'type': 'PORT_SCAN',
                    'src': src,
                    'dst': dst,
                    'detail': f"FIN scan detected (dport {tcp.dport})"
                })
            # XMAS Scan
            elif flags == 'FPU':
                alerts.append({
                    'level': 'WARNING',
                    'type': 'PORT_SCAN',
                    'src': src,
                    'dst': dst,
                    'detail': f"XMAS scan detected (dport {tcp.dport})"
                })
            # NULL Scan
            elif flags == 0:
                alerts.append({
                    'level': 'WARNING',
                    'type': 'PORT_SCAN',
                    'src': src,
                    'dst': dst,
                    'detail': f"NULL scan detected (dport {tcp.dport})"
                })
                
        elif pkt.haslayer(UDP):
            udp = pkt[UDP]
            history = self.udp_history[(src, dst)]
            history.append((pkt_time, udp.dport))
            self._clean_old(history, pkt_time)
            
            unique_ports = len(set(p for _, p in history))
            if unique_ports > self.udp_threshold:
                alerts.append({
                    'level': 'WARNING',
                    'type': 'PORT_SCAN',
                    'src': src,
                    'dst': dst,
                    'detail': f"UDP scan: {unique_ports} ports in {self.window_seconds}s"
                })
                history.clear()
                
        return alerts
