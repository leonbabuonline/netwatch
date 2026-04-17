from scapy.all import sniff, IP, TCP, UDP, ICMP
from datetime import datetime

def parse_packet(packet):
    if not packet.haslayer(IP):
        return

    proto = "OTHER"
    src_port = 0
    dst_port = 0

    if packet.haslayer(TCP):
        proto = "TCP"
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
    elif packet.haslayer(UDP):
        proto = "UDP"
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport
    elif packet.haslayer(ICMP):
        proto = "ICMP"

    print(f"[{datetime.now().strftime('%H:%M:%S')}] "
          f"{packet[IP].src}:{src_port} → "
          f"{packet[IP].dst}:{dst_port} | "
          f"{proto} | "
          f"{len(packet)} bytes")

print("[*] Starting packet capture... (Ctrl+C to stop)")
sniff(prn=parse_packet, store=False)