import pytest
from detectors.port_scan import PortScanDetector
from scapy.all import IP, TCP, UDP
import time

def test_syn_scan():
    config = {'syn_threshold': '5', 'window_seconds': '10'}
    detector = PortScanDetector(config)
    
    alerts = []
    # Send 6 SYN packets to different ports
    for port in range(100, 107):
        pkt = IP(src="192.168.1.5", dst="10.0.0.1")/TCP(sport=12345, dport=port, flags="S")
        pkt.time = time.time()
        res = detector.process(pkt)
        if res: alerts.extend(res)
        
    assert len(alerts) > 0
    assert alerts[0]['type'] == 'PORT_SCAN'
    assert alerts[0]['level'] == 'CRITICAL'
    assert alerts[0]['src'] == '192.168.1.5'

def test_fin_scan():
    config = {}
    detector = PortScanDetector(config)
    pkt = IP(src="10.0.0.2", dst="192.168.1.1")/TCP(dport=80, flags="F")
    pkt.time = time.time()
    
    alerts = detector.process(pkt)
    assert len(alerts) == 1
    assert alerts[0]['type'] == 'PORT_SCAN'
    assert 'FIN' in alerts[0]['detail']
    
def test_udp_scan():
    config = {'udp_threshold': '2', 'window_seconds': '10'}
    detector = PortScanDetector(config)
    
    alerts = []
    for port in range(53, 57):
        pkt = IP(src="10.0.0.3", dst="192.168.1.1")/UDP(sport=12345, dport=port)
        pkt.time = time.time()
        res = detector.process(pkt)
        if res: alerts.extend(res)
        
    assert len(alerts) > 0
    assert alerts[0]['type'] == 'PORT_SCAN'
    assert alerts[0]['level'] == 'WARNING'
