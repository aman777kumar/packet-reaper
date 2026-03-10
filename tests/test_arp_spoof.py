import pytest
from detectors.arp_spoof import ARPSpoofDetector
from scapy.all import ARP
import time

def test_arp_spoofing():
    config = {}
    detector = ARPSpoofDetector(config)
    
    # First ARP reply (establishes baseline)
    pkt1 = ARP(op=2, psrc="192.168.1.1", hwsrc="aa:bb:cc:dd:ee:ff")
    pkt1.time = time.time()
    res1 = detector.process(pkt1)
    assert not res1 # No alerts
    
    # Second ARP reply from same IP but different MAC
    pkt2 = ARP(op=2, psrc="192.168.1.1", hwsrc="11:22:33:44:55:66")
    pkt2.time = time.time() + 1
    res2 = detector.process(pkt2)
    
    assert res2
    assert res2[0]['type'] == 'ARP_SPOOF'
    assert res2[0]['level'] == 'CRITICAL'
