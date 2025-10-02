from scapy.all import sniff, IP, TCP, UDP, ICMP

# Function to process each captured packet
def process_packet(packet):
    if packet.haslayer(IP):  # Check if packet has IP layer
        ip_layer = packet[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        proto = ip_layer.proto
        
        # Identify protocol
        protocol_name = ""
        if proto == 6:
            protocol_name = "TCP"
        elif proto == 17:
            protocol_name = "UDP"
        elif proto == 1:
            protocol_name = "ICMP"
        else:
            protocol_name = str(proto)

        print(f"\n[+] Packet Captured:")
        print(f"    Source IP: {src_ip}")
        print(f"    Destination IP: {dst_ip}")
        print(f"    Protocol: {protocol_name}")

        # Show payload (if available)
        if packet.haslayer(TCP) or packet.haslayer(UDP):
            payload = bytes(packet[TCP].payload) if packet.haslayer(TCP) else bytes(packet[UDP].payload)
            if payload:
                print(f"    Payload: {payload[:50]}...")  # print first 50 bytes

# Capture packets (Ctrl+C to stop)
print("Starting network sniffer... Press Ctrl+C to stop.\n")
sniff(prn=process_packet, store=False)
