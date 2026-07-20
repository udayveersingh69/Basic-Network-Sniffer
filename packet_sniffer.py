from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw


def analyze_packet(packet):
    print("\n" + "=" * 60)

    # Check whether the packet contains an IP layer
    if packet.haslayer(IP):
        source_ip = packet[IP].src
        destination_ip = packet[IP].dst

        print("Source IP      :", source_ip)
        print("Destination IP :", destination_ip)

        # Identify the protocol
        if packet.haslayer(TCP):
            print("Protocol       : TCP")
            print("Source Port    :", packet[TCP].sport)
            print("Destination Port:", packet[TCP].dport)

        elif packet.haslayer(UDP):
            print("Protocol       : UDP")
            print("Source Port    :", packet[UDP].sport)
            print("Destination Port:", packet[UDP].dport)

        elif packet.haslayer(ICMP):
            print("Protocol       : ICMP")

        else:
            print("Protocol       : Other")

        print("Packet Length  :", len(packet), "bytes")

        # Display payload when present
        if packet.haslayer(Raw):
            payload = packet[Raw].load

            try:
                readable_payload = payload.decode(
                    "utf-8",
                    errors="replace"
                )
                print("Payload        :", readable_payload[:100])
            except Exception:
                print("Payload        :", payload[:100])

        else:
            print("Payload        : No payload available")

    else:
        print("Non-IP packet captured")
        print("Packet Summary :", packet.summary())

    print("=" * 60)


print("Basic Network Sniffer Started")
print("Capturing 20 packets...\n")

sniff(
    prn=analyze_packet,
    count=20,
    store=False
)

print("\nPacket capturing completed.")