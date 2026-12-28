import argparse
import platform
import sqlite3
import struct
import time
from pingql import Engine


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(int.from_bytes(data[i:i+2], "big")
                for i in range(0, len(data), 2))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def request(payload):
    icmp = struct.pack("!BBHHH", 8, 0, 0, 4660, 1) + payload
    icmp = icmp[:2] + struct.pack("!H", checksum(icmp)) + icmp[4:]

    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, 20 + len(icmp), 4660, 0, 64, 1, 0,
        bytes.fromhex("C0000201"),
        bytes.fromhex("C0000202")
    )

    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return header + icmp


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("-n", type=int, default=5000)
    parser.add_argument("--payload", type=int, default=56)
    args = parser.parse_args()

    if args.n < 1 or not 0 <= args.payload <= 1472:
        parser.error("invalid packet count or payload size")

    packet = request(b"x" * args.payload)
    engine = Engine()

    try:
        for _ in range(100):
            engine.reply(packet)

        start = time.perf_counter()

        for _ in range(args.n):
            engine.reply(packet)

        elapsed = time.perf_counter() - start
    finally:
        engine.close()

    print(f"SQLite {sqlite3.sqlite_version} / {platform.machine()}")
    print(f"IPv4 packet size: {len(packet)} bytes")
    print(f"{args.n:,} packets in {elapsed:.3f}s")
    print(f"{args.n/elapsed:,.0f} replies/sec; {elapsed/args.n*1e6:,.1f} us/reply")
    print("In-process, single-threaded, no TUN overhead")


if __name__ == "__main__":
    main()
