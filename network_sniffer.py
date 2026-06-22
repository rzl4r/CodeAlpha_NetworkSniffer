"""
TASK 1: Basic Network Sniffer
Uses: scapy (primary), socket (fallback)
Displays: Source/Destination IPs, Protocols, Payloads
"""

# ─────────────────────────────────────────────
# SECTION 1: Imports
# ─────────────────────────────────────────────
import sys
import socket
import struct
import textwrap
from datetime import datetime
try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS, Raw, Ether
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    print("[!] scapy not found. Falling back to raw socket mode.")
    print("[!] Install scapy with: pip install scapy\n")


# ─────────────────────────────────────────────
# SECTION 2: Config
# ─────────────────────────────────────────────
PACKET_COUNT  = 20        
INTERFACE     = None      
FILTER        = ""        
SHOW_PAYLOAD  = True      
MAX_PAYLOAD   = 96        
DIVIDER       = "─" * 65


# ─────────────────────────────────────────────
# SECTION 3: Scapy-based Sniffer
# ─────────────────────────────────────────────

def get_protocol_name(pkt):
    """Identify the highest-level protocol in the packet."""
    if pkt.haslayer(DNS):
        return "DNS"
    elif pkt.haslayer(TCP):
        sport, dport = pkt[TCP].sport, pkt[TCP].dport
        if sport == 80 or dport == 80:
            return "HTTP"
        elif sport == 443 or dport == 443:
            return "HTTPS"
        elif sport == 22 or dport == 22:
            return "SSH"
        elif sport == 21 or dport == 21:
            return "FTP"
        return "TCP"
    elif pkt.haslayer(UDP):
        return "UDP"
    elif pkt.haslayer(ICMP):
        return "ICMP"
    elif pkt.haslayer(IP):
        return "IP"
    else:
        return "OTHER"


def format_payload(data, max_bytes=MAX_PAYLOAD):
    """Format payload as hex + ASCII side-by-side (Wireshark style)."""
    data = data[:max_bytes]
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i:i+16]
        hex_part  = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"  {i:04x}  {hex_part:<48}  {ascii_part}")
    return "\n".join(lines)


def scapy_packet_handler(pkt):
    """Callback for each captured packet (scapy mode)."""
    if not pkt.haslayer(IP):
        return  # Skip non-IP packets (ARP, etc.)

    timestamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    ip        = pkt[IP]
    protocol  = get_protocol_name(pkt)
    src_ip    = ip.src
    dst_ip    = ip.dst
    ttl       = ip.ttl
    pkt_len   = len(pkt)

    print(DIVIDER)
    print(f"  [{timestamp}]  Protocol: {protocol:<8}  Length: {pkt_len} bytes")
    print(f"  SRC : {src_ip}")
    print(f"  DST : {dst_ip}")
    print(f"  TTL : {ttl}")

    # ── TCP Details ──
    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        flags = tcp.sprintf("%flags%")
        print(f"  PORT: {tcp.sport} → {tcp.dport}   Flags: {flags}   Seq: {tcp.seq}")

    # ── UDP Details ──
    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        print(f"  PORT: {udp.sport} → {udp.dport}   Len: {udp.len}")

    # ── ICMP Details ──
    elif pkt.haslayer(ICMP):
        icmp = pkt[ICMP]
        icmp_types = {0: "Echo Reply", 8: "Echo Request", 3: "Dest Unreachable", 11: "TTL Exceeded"}
        icmp_name  = icmp_types.get(icmp.type, f"Type {icmp.type}")
        print(f"  ICMP: {icmp_name}  Code: {icmp.code}")

    # ── DNS Details ──
    if pkt.haslayer(DNS):
        dns = pkt[DNS]
        if dns.qd:  # Query
            print(f"  DNS : Query → {dns.qd.qname.decode(errors='replace')}")
        if dns.an:  # Answer
            print(f"  DNS : Answer → {dns.an.rdata}")

    # ── Payload ──
    if SHOW_PAYLOAD and pkt.haslayer(Raw):
        raw = bytes(pkt[Raw].load)
        print(f"  PAYLOAD ({len(raw)} bytes):")
        print(format_payload(raw))


def run_scapy_sniffer():
    """Start packet capture using scapy."""
    print(f"\n{'═'*65}")
    print(f"  NETWORK SNIFFER — scapy mode")
    print(f"  Interface : {INTERFACE or 'auto'}")
    print(f"  Filter    : {FILTER or 'none'}")
    print(f"  Count     : {PACKET_COUNT or 'unlimited'}")
    print(f"{'═'*65}\n")

    try:
        sniff(
            iface=INTERFACE,
            filter=FILTER,
            prn=scapy_packet_handler,
            count=PACKET_COUNT,
            store=False
        )
    except PermissionError:
        print("\n[!] Permission denied. Run with sudo/administrator privileges.")
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n\n[*] Capture stopped by user.")


# ─────────────────────────────────────────────
# SECTION 4: Raw Socket Fallback (Linux only)
# ─────────────────────────────────────────────

PROTO_MAP = {1: "ICMP", 6: "TCP", 17: "UDP"}

def parse_ip_header(raw):
    """Parse a 20-byte IP header from raw bytes."""
    iph    = struct.unpack("!BBHHHBBH4s4s", raw[:20])
    ihl    = (iph[0] & 0xF) * 4     
    proto  = iph[6]
    src    = socket.inet_ntoa(iph[8])
    dst    = socket.inet_ntoa(iph[9])
    return ihl, proto, src, dst


def parse_tcp_header(raw):
    """Parse TCP header fields."""
    tcph      = struct.unpack("!HHLLBBHHH", raw[:20])
    src_port  = tcph[0]
    dst_port  = tcph[1]
    data_off  = (tcph[4] >> 4) * 4   
    flag_byte = tcph[5]
    flags = {
        "URG": bool(flag_byte & 0x20),
        "ACK": bool(flag_byte & 0x10),
        "PSH": bool(flag_byte & 0x08),
        "RST": bool(flag_byte & 0x04),
        "SYN": bool(flag_byte & 0x02),
        "FIN": bool(flag_byte & 0x01),
    }
    active_flags = [f for f, v in flags.items() if v]
    return src_port, dst_port, data_off, ",".join(active_flags) or "NONE"


def parse_udp_header(raw):
    """Parse UDP header fields."""
    udph = struct.unpack("!HHHH", raw[:8])
    return udph[0], udph[1], udph[2] 


def run_socket_sniffer():
    """Fallback sniffer using raw sockets (requires Linux + root)."""
    print(f"\n{'═'*65}")
    print(f"  NETWORK SNIFFER — raw socket mode (Linux/root only)")
    print(f"  Count: {PACKET_COUNT or 'unlimited'}")
    print(f"{'═'*65}\n")

    try:
        conn = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0800))
    except AttributeError:
        print("[!] AF_PACKET not supported on this OS (Windows/macOS).")
        print("[!] Please install scapy: pip install scapy")
        sys.exit(1)
    except PermissionError:
        print("[!] Permission denied. Run as root.")
        sys.exit(1)

    count = 0
    try:
        while True:
            if PACKET_COUNT and count >= PACKET_COUNT:
                break

            raw_data, _ = conn.recvfrom(65535)
            ip_raw = raw_data[14:]
            try:
                ihl, proto, src, dst = parse_ip_header(ip_raw)
            except struct.error:
                continue

            proto_name = PROTO_MAP.get(proto, f"PROTO:{proto}")
            timestamp  = datetime.now().strftime("%H:%M:%S.%f")[:-3]

            print(DIVIDER)
            print(f"  [{timestamp}]  Protocol: {proto_name:<6}  PKT# {count+1}")
            print(f"  SRC : {src}")
            print(f"  DST : {dst}")

            transport = ip_raw[ihl:]

            if proto == 6 and len(transport) >= 20:   # TCP
                sp, dp, thl, flags = parse_tcp_header(transport)
                print(f"  PORT: {sp} → {dp}   Flags: {flags}")
                payload = transport[thl:]
            elif proto == 17 and len(transport) >= 8:  # UDP
                sp, dp, length = parse_udp_header(transport)
                print(f"  PORT: {sp} → {dp}   Len: {length}")
                payload = transport[8:]
            elif proto == 1 and len(transport) >= 4:   # ICMP
                icmp_type, icmp_code = transport[0], transport[1]
                icmp_types = {0: "Echo Reply", 8: "Echo Request", 3: "Unreachable"}
                print(f"  ICMP: {icmp_types.get(icmp_type, f'Type {icmp_type}')}  Code: {icmp_code}")
                payload = transport[4:]
            else:
                payload = transport

            if SHOW_PAYLOAD and payload:
                print(f"  PAYLOAD ({len(payload)} bytes):")
                print(format_payload(payload))

            count += 1

    except KeyboardInterrupt:
        print(f"\n\n[*] Capture stopped. {count} packets captured.")
    finally:
        conn.close()


# ─────────────────────────────────────────────
# SECTION 5: Entry Point
# ─────────────────────────────────────────────

if __name__ == "__main__":

    if len(sys.argv) > 1:
        PACKET_COUNT = int(sys.argv[1])
    if len(sys.argv) > 2:
        INTERFACE = sys.argv[2]
    if len(sys.argv) > 3:
        FILTER = sys.argv[3]

    if SCAPY_AVAILABLE:
        run_scapy_sniffer()
    else:
        run_socket_sniffer()