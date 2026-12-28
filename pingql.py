import argparse
import fcntl
import ipaddress
import os
import sqlite3
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TUNSETIFF = 0x400454CA
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000


class Engine:
    def __init__(self, address="192.0.2.2"):
        if sqlite3.sqlite_version_info < (3, 35, 0):
            raise RuntimeError("SQLite 3.35 or newer is required")
        self.address = ipaddress.IPv4Address(address).packed
        self.query = (ROOT / "ping.sql").read_text()
        self.db = sqlite3.connect(":memory:")
        self.db.execute("PRAGMA query_only=ON")

    def reply(self, packet):
        row = self.db.execute(self.query, {
            "packet": packet,
            "address": self.address,
        }).fetchone()
        return bytes.fromhex(row[0]) if row is not None else None

    def close(self):
        self.db.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--interface", default="pingql")
    parser.add_argument("--address", default="192.0.2.2")
    args = parser.parse_args()
    name = args.interface.encode()
    if not 1 <= len(name) <= 15:
        parser.error("interface name must be 1–15 bytes")
    engine = Engine(args.address)
    try:
        fd = os.open("/dev/net/tun", os.O_RDWR)
        try:
            fcntl.ioctl(fd, TUNSETIFF, struct.pack(
                "16sH22x", name, IFF_TUN | IFF_NO_PI
            ))
            print(f"pingql listening on {args.interface} at {args.address}", flush=True)
            while True:
                packet = os.read(fd, 65535)
                response = engine.reply(packet)
                if response is not None:
                    if os.write(fd, response) != len(response):
                        raise OSError("short TUN packet write")
        finally:
            os.close(fd)
    except KeyboardInterrupt:
        pass
    finally:
        engine.close()


if __name__ == "__main__":
    main()
