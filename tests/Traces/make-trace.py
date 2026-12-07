#!/usr/bin/env python3
"""Build the synthetic traces for the tests. Standard library only; no checksums
(run zeek with -C).

    python3 make-trace.py [output-directory]

Sources are documentation addresses, destinations are private addresses.

icmp-scans.pcap:

  198.51.100.50  echo requests to 30 hosts (10.1.0.1-30), three of
                 which answer                    -> ICMPAddressScan at the 25th
  198.51.100.51  timestamp requests to 30 hosts  -> TimestampScan
  198.51.100.52  information requests to 30 hosts -> InfoRequestScan
  198.51.100.53  address mask requests to 30 hosts -> AddressMaskScan
  198.51.100.54  echo requests to 24 hosts       -> nothing: below the threshold
  198.51.100.55  40 echo requests to one host    -> nothing

Each of the first four also gets a ScanSummary (30 hosts) when Zeek stops.

For the cluster test the packets are also written alternating into
icmp-scans-part1.pcap and icmp-scans-part2.pcap: each worker sees a source
reach 15 hosts, below the threshold.
"""
import os
import struct
import sys

OUT_DIR = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.abspath(__file__))
BASE_TIME = 1798761600      # fixed, so that the traces are the same on every run


def ip(a):
    return bytes(int(x) for x in a.split("."))


def icmp(src, dst, itype, ident, seq, data):
    eth = bytes.fromhex("020000000002") + bytes.fromhex("020000000001") + b"\x08\x00"
    body = struct.pack("!BBHHH", itype, 0, 0, ident, seq) + data
    iph = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 1, 0, 64, 1, 0, ip(src), ip(dst))
    return eth + iph + body


ECHO, ECHO_REPLY, TIMESTAMP, INFO, MASK = 8, 0, 13, 15, 17
packets = []


def scan(src, itype, net, hosts, data):
    for h in range(1, hosts + 1):
        dst = "10.1.%d.%d" % (net, h)
        packets.append(icmp(src, dst, itype, 100, h, data))
        if itype == ECHO and h <= 3:
            packets.append(icmp(dst, src, ECHO_REPLY, 100, h, data))


scan("198.51.100.50", ECHO, 0, 30, b"test-ping-payload")
scan("198.51.100.51", TIMESTAMP, 1, 30, bytes(12))
scan("198.51.100.52", INFO, 2, 30, b"")
scan("198.51.100.53", MASK, 3, 30, bytes(4))
scan("198.51.100.54", ECHO, 4, 24, b"test-ping-payload")
for n in range(40):
    packets.append(icmp("198.51.100.55", "10.1.5.1", ECHO, 200, n, b"test-ping-payload"))


def write(name, frames):
    path = os.path.join(OUT_DIR, name)
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for n, fr in enumerate(frames):
            f.write(struct.pack("<IIII", BASE_TIME + n // 20, (n % 20) * 50000, len(fr), len(fr)) + fr)
    print(path, len(frames), "frames")


write("icmp-scans.pcap", packets)
write("icmp-scans-part1.pcap", packets[0::2])
write("icmp-scans-part2.pcap", packets[1::2])
