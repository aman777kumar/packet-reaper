from scapy.all import wrpcap, Ether, IP, TCP, UDP, ICMP, DNS, DNSQR, ARP
import time

pkts = []
base_time = time.time()

# 1. Port Scan (SYN) from 192.168.1.100 to 10.0.0.1
for i, port in enumerate(range(100, 130)):
    pkt = Ether(src="00:11:22:33:44:55", dst="ff:ff:ff:ff:ff:ff")/IP(src="192.168.1.100", dst="10.0.0.1")/TCP(sport=12345, dport=port, flags="S")
    pkt.time = base_time + (i * 0.1)
    pkts.append(pkt)

# 2. ARP Spoofing from 192.168.1.200
pkt = Ether(src="00:aa:bb:cc:dd:ee", dst="ff:ff:ff:ff:ff:ff")/ARP(op=2, psrc="192.168.1.1", hwsrc="00:aa:bb:cc:dd:ee")
pkt.time = base_time + 5.0
pkts.append(pkt)

pkt = Ether(src="66:77:88:99:aa:bb", dst="ff:ff:ff:ff:ff:ff")/ARP(op=2, psrc="192.168.1.1", hwsrc="66:77:88:99:aa:bb")
pkt.time = base_time + 6.0
pkts.append(pkt)

# 3. ICMP Flood from 192.168.1.150
for i in range(150):
    pkt = Ether(src="11:22:33:44:55:66", dst="ff:ff:ff:ff:ff:ff")/IP(src="192.168.1.150", dst="10.0.0.2")/ICMP(type=8)
    pkt.time = base_time + 7.0 + (i * 0.001)
    pkts.append(pkt)

# 4. Long DNS query
pkt = Ether(src="aa:bb:cc:dd:ee:ff", dst="ff:ff:ff:ff:ff:ff")/IP(src="10.0.0.5", dst="8.8.8.8")/UDP(sport=5353, dport=53)/DNS(qd=DNSQR(qname="a"*60 + ".com"))
pkt.time = base_time + 8.0
pkts.append(pkt)

wrpcap("sample.pcap", pkts)
print("Generated sample.pcap")
