#!/usr/bin/env python3
"""
packet_sniffer.py — Educational network packet capture & analysis tool.

Captures live packets on a network interface and prints useful details:
source/destination IPs and ports, protocol, packet size, TCP flags,
and a hex/ASCII preview of the payload.

Requires root/administrator privileges to open a raw socket
(on Linux: `sudo python3 packet_sniffer.py`).

Primary implementation uses Scapy (install with: pip install scapy).
A pure-`socket` fallback is included for systems without Scapy, showing
how the same job can be done with lower-level primitives.
"""

import argparse
import sys
import textwrap
from datetime import datetime

# ---------------------------------------------------------------------------
# Scapy-based implementation (recommended: handles all protocol parsing for you)
# ---------------------------------------------------------------------------

def run_with_scapy(iface, count, bpf_filter, verbose):
    from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP, Raw

    def describe_packet(pkt):
        ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        lines = [f"\n[{ts}] Packet #{describe_packet.count} — {len(pkt)} bytes"]
        describe_packet.count += 1

        # --- Network layer ---
        if pkt.haslayer(IP):
            ip = pkt[IP]
            proto_map = {6: "TCP", 17: "UDP", 1: "ICMP"}
            proto_name = proto_map.get(ip.proto, str(ip.proto))
            lines.append(f"  IPv4  {ip.src} -> {ip.dst}  proto={proto_name} ttl={ip.ttl}")
        elif pkt.haslayer(IPv6):
            ip6 = pkt[IPv6]
            lines.append(f"  IPv6  {ip6.src} -> {ip6.dst}  next_header={ip6.nh}")
        else:
            lines.append("  (non-IP packet, e.g. ARP)")
            if verbose:
                lines.append(f"  {pkt.summary()}")
            print("\n".join(lines))
            return

        # --- Transport layer ---
        if pkt.haslayer(TCP):
            tcp = pkt[TCP]
            flags = str(tcp.flags)
            lines.append(f"  TCP   {tcp.sport} -> {tcp.dport}  flags={flags} seq={tcp.seq} ack={tcp.ack}")
        elif pkt.haslayer(UDP):
            udp = pkt[UDP]
            lines.append(f"  UDP   {udp.sport} -> {udp.dport}  len={udp.len}")
        elif pkt.haslayer(ICMP):
            icmp = pkt[ICMP]
            lines.append(f"  ICMP  type={icmp.type} code={icmp.code}")

        # --- Payload preview ---
        if pkt.haslayer(Raw):
            payload = bytes(pkt[Raw].load)
            preview = payload[:64]
            hex_str = preview.hex(" ")
            ascii_str = "".join(chr(b) if 32 <= b < 127 else "." for b in preview)
            lines.append(f"  Payload ({len(payload)} bytes, showing up to 64):")
            lines.append(f"    hex:   {hex_str}")
            lines.append(f"    ascii: {ascii_str}")

        print("\n".join(lines))

    describe_packet.count = 1

    print(f"Starting capture on interface={iface or 'default'} "
          f"filter={bpf_filter or '(none)'} count={count or 'infinite'}")
    print("Press Ctrl+C to stop.\n")

    # NOTE: We deliberately avoid passing count= directly to sniff().
    # Some Scapy versions on newer Python releases (e.g. 3.14) hit an
    # internal bug comparing count to a None session.count, raising:
    #   TypeError: '<' not supported between instances of 'int' and 'NoneType'
    # Using a stop_filter callback avoids that code path entirely while
    # achieving the same "stop after N packets" behavior.
    if count:
        def stop_after_count(pkt):
            return describe_packet.count > count

        sniff(
            iface=iface,
            filter=bpf_filter,
            prn=describe_packet,
            store=False,
            stop_filter=stop_after_count,
        )
    else:
        sniff(
            iface=iface,
            filter=bpf_filter,
            prn=describe_packet,
            store=False,
        )


# ---------------------------------------------------------------------------
# Raw-socket fallback (no Scapy required) — Linux only.
# Demonstrates manual parsing of Ethernet/IP/TCP/UDP headers.
# ---------------------------------------------------------------------------

def run_with_socket(count):
    import socket
    import struct

    def parse_ip_header(data):
        # IP header is the first 20 bytes (min, no options)
        iph = struct.unpack("!BBHHHBBH4s4s", data[:20])
        version_ihl = iph[0]
        ihl = (version_ihl & 0xF) * 4
        ttl = iph[5]
        proto = iph[6]
        src = socket.inet_ntoa(iph[8])
        dst = socket.inet_ntoa(iph[9])
        return {"ihl": ihl, "ttl": ttl, "proto": proto, "src": src, "dst": dst}

    def parse_tcp_header(data):
        tcph = struct.unpack("!HHLLBBHHH", data[:20])
        return {
            "sport": tcph[0],
            "dport": tcph[1],
            "seq": tcph[2],
            "ack": tcph[3],
            "flags": tcph[5],
        }

    def parse_udp_header(data):
        udph = struct.unpack("!HHHH", data[:8])
        return {"sport": udph[0], "dport": udph[1], "len": udph[2]}

    proto_names = {6: "TCP", 17: "UDP", 1: "ICMP"}

    try:
        # AF_PACKET + ETH_P_ALL captures raw Ethernet frames (Linux-specific).
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
    except (AttributeError, PermissionError, OSError) as e:
        print(f"Could not open raw socket ({e}). Try running as root on Linux, "
              f"or install scapy instead: pip install scapy")
        sys.exit(1)

    print("Starting raw-socket capture. Press Ctrl+C to stop.\n")
    seen = 0
    try:
        while count is None or seen < count:
            raw_packet, addr = sock.recvfrom(65535)
            eth_header = raw_packet[:14]
            eth_proto = struct.unpack("!6s6sH", eth_header)[2]

            # 0x0800 = IPv4 EtherType
            if eth_proto == 0x0800:
                ip_data = raw_packet[14:]
                ip = parse_ip_header(ip_data)
                seen += 1
                ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
                proto_name = proto_names.get(ip["proto"], str(ip["proto"]))
                print(f"[{ts}] Packet #{seen} — {len(raw_packet)} bytes")
                print(f"  IPv4  {ip['src']} -> {ip['dst']}  proto={proto_name} ttl={ip['ttl']}")

                transport_data = ip_data[ip["ihl"]:]
                if ip["proto"] == 6 and len(transport_data) >= 20:
                    tcp = parse_tcp_header(transport_data)
                    print(f"  TCP   {tcp['sport']} -> {tcp['dport']}  "
                          f"flags={tcp['flags']:#04x} seq={tcp['seq']} ack={tcp['ack']}")
                elif ip["proto"] == 17 and len(transport_data) >= 8:
                    udp = parse_udp_header(transport_data)
                    print(f"  UDP   {udp['sport']} -> {udp['dport']}  len={udp['len']}")
                print()
    except KeyboardInterrupt:
        print("\nCapture stopped by user.")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="Educational packet capture & analysis tool.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            Examples:
              sudo python3 packet_sniffer.py
              sudo python3 packet_sniffer.py --iface eth0 --filter "tcp port 80" --count 20
              sudo python3 packet_sniffer.py --backend socket --count 10
        """),
    )
    parser.add_argument("--iface", default=None, help="Network interface to sniff on (default: scapy's default)")
    parser.add_argument("--count", type=int, default=0, help="Number of packets to capture (0 = infinite)")
    parser.add_argument("--filter", dest="bpf_filter", default=None,
                         help="BPF filter, e.g. 'tcp', 'udp port 53', 'icmp' (scapy backend only)")
    parser.add_argument("--verbose", action="store_true", help="Print extra detail for non-IP packets")
    parser.add_argument("--backend", choices=["scapy", "socket"], default="scapy",
                         help="Which capture backend to use (default: scapy)")
    args = parser.parse_args()

    count = args.count if args.count > 0 else None

    if args.backend == "scapy":
        try:
            run_with_scapy(args.iface, count, args.bpf_filter, args.verbose)
        except ImportError:
            print("Scapy is not installed. Install it with:\n  pip install scapy\n"
                  "Falling back to the raw-socket implementation instead.\n")
            run_with_socket(count)
        except PermissionError:
            print("Permission denied. Packet capture requires elevated privileges.\n"
                  "Try: sudo python3 packet_sniffer.py")
            sys.exit(1)
    else:
        run_with_socket(count)


if __name__ == "__main__":
    main()