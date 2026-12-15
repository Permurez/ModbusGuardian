#!/usr/bin/env python3
"""Builds docs/modbus-attacks.pcap: one hand-crafted packet per detection
rule in README, so running modbus-guardian against it demonstrates every
rule firing without a live network. Writes raw bytes with the standard
library only (no scapy), since nothing here needs real checksums or
options: packet_parser.cpp never validates them.
"""
import struct
from pathlib import Path

SERVER_PORT = 5020
OUT_PATH = Path(__file__).resolve().parent.parent / "docs" / "modbus-attacks.pcap"


def mac(s):
    return bytes(int(b, 16) for b in s.split(":"))


def ipv4(s):
    return bytes(int(b) for b in s.split("."))


def eth_ip_tcp(src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port, payload):
    tcp_len = 20 + len(payload)
    ip_total_len = 20 + tcp_len
    eth = dst_mac + src_mac + b"\x08\x00"
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, ip_total_len, 0, 0, 64, 6, 0, ipv4(src_ip), ipv4(dst_ip),
    )
    tcp = struct.pack("!HHIIBBHHH", src_port, dst_port, 0, 0, 0x50, 0x18, 0xFFFF, 0, 0)
    return eth + ip + tcp + payload


def pcap_global_header():
    # magic, version_major, version_minor, thiszone, sigfigs, snaplen, network (LINKTYPE_ETHERNET)
    return struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)


def pcap_record(ts_sec, ts_usec, data):
    return struct.pack("<IIII", ts_sec, ts_usec, len(data), len(data)) + data


MAC_SERVER = mac("02:00:00:00:00:01")
MAC_ATTACKER = mac("02:00:00:00:00:0a")
MAC_MASTER = mac("02:00:00:00:00:0b")
MAC_SPOOFED = mac("02:00:00:00:00:0c")

T0 = 1700000000
packets = []

# Malformed frame rule: MBAP length field 300, above MB_MAX_LENGTH_FIELD (254).
bad_length = bytes([0x00, 0x01, 0x00, 0x00, 0x01, 0x2C])
packets.append((T0, 0, eth_ip_tcp(MAC_ATTACKER, MAC_SERVER, "10.0.0.5", "10.0.0.1", 51820, SERVER_PORT, bad_length)))

# Write request rule: FC06, tid=2, uid=1, addr=5, value=1234 (0x04D2).
write_req = bytes([0x00, 0x02, 0x00, 0x00, 0x00, 0x06, 0x01, 0x06, 0x00, 0x05, 0x04, 0xD2])
packets.append((T0, 1000, eth_ip_tcp(MAC_ATTACKER, MAC_SERVER, "10.0.0.5", "10.0.0.1", 51820, SERVER_PORT, write_req)))

# Unknown function code rule: code 0x2B is not one of the eight this project recognizes.
unknown_fc = bytes([0x00, 0x03, 0x00, 0x00, 0x00, 0x02, 0x01, 0x2B])
packets.append((T0, 2000, eth_ip_tcp(MAC_ATTACKER, MAC_SERVER, "10.0.0.5", "10.0.0.1", 51820, SERVER_PORT, unknown_fc)))

# ARP spoofing rule: 10.0.0.9 first seen behind MAC_MASTER, then behind MAC_SPOOFED.
dummy = bytes([0x00])
packets.append((T0, 3000, eth_ip_tcp(MAC_MASTER, MAC_SERVER, "10.0.0.9", "10.0.0.1", 40000, SERVER_PORT, dummy)))
packets.append((T0, 4000, eth_ip_tcp(MAC_SPOOFED, MAC_SERVER, "10.0.0.9", "10.0.0.1", 40000, SERVER_PORT, dummy)))

# Request flood rule: 51 requests from 10.0.0.20 within one second (FLOOD_MAX_REQUESTS=50).
for i in range(51):
    packets.append((T0, 5000 + i * 1000,
                     eth_ip_tcp(MAC_ATTACKER, MAC_SERVER, "10.0.0.20", "10.0.0.1", 50000, SERVER_PORT, dummy)))

OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
with open(OUT_PATH, "wb") as f:
    f.write(pcap_global_header())
    for ts_sec, ts_usec, data in packets:
        f.write(pcap_record(ts_sec, ts_usec, data))

print(f"wrote {len(packets)} packets to {OUT_PATH}")
