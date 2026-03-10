import pytest
from detectors.anomaly import AnomalyDetector
from scapy.all import IP, ICMP, UDP
import time

def test_icmp_flood():
    config = {'icmp_flood_threshold': '5'}
    detector = AnomalyDetector(config)
    
    alerts = []
    base_time = time.time()
    for i in range(10):
        # type=8 is echo request
        pkt = IP(src="10.0.0.5", dst="192.168.1.1")/ICMP(type=8)
        pkt.time = base_time + (i * 0.05) # all within 1 second
        res = detector.process(pkt)
        if res: alerts.extend(res)
        
    assert len(alerts) > 0
    assert alerts[0]['type'] == 'ICMP_FLOOD'
    assert alerts[0]['level'] == 'WARNING'

def test_protocol_anomaly():
    config = {}
    detector = AnomalyDetector(config)
    
    # Protocol 99 is uncommon
    pkt = IP(src="10.0.0.5", dst="192.168.1.1", proto=99)
    pkt.time = time.time()
    
    alerts = detector.process(pkt)
    assert len(alerts) == 1
    assert alerts[0]['type'] == 'PROTOCOL_ANOMALY'
    assert alerts[0]['level'] == 'INFO'
