# pingql

An IPv4/ICMP echo responder in one SQLite SELECT statement.

## run

Requires Linux x86-64, Python 3.10+, SQLite 3.35+, iproute2 and access to
`/dev/net/tun`. 

```sh
make live
```

In another terminal:

```sh
ping -c 5 -I pingql 192.0.2.2
```

The script creates a dedicated TUN interface and the local test route, runs the
adapter as the current user, and attempts to remove the interface when it
exits. The test subnet is 192.0.2.0/30.

To configure and run the interface manually instead:

```sh
make up
make run
make down
```

Stop the running adapter before using `make down`.

## architecture

```text
ping -> Linux IP routing -> TUN -> Python -> SQLite
```
& vice versa

TUN supplies raw IP packets and the Python adapter opens
the interface, binds its packet as a BLOB to `:packet`, executes
[`ping.sql`](ping.sql), and writes the returned packet bytes back to TUN.
The endpoint address is supplied as a configuration parameter, `:address`.

The query:

1. Enumerates the bytes of the incoming packet.
2. Parses the IPv4 header and verifies length, version, TTL, protocol, and
   fragmentation constraints.
3. Checks the destination and accepts only ICMP echo requests with code zero.
4. Splits the IPv4 header and ICMP message into 16bit words.
5. Validates both Internet checksums.
6. Constructs a new IPv4 header, swaps the addresses, and creates an echo
   reply with the original identifier, sequence number, and payload.
7. Calculates fresh checksums and emits the complete reply as hexadecimal.

Invalid or unsupported packets return no rows.

## benchmarks

AMD Ryzen 9 5950X, Arch Linux, SQLite 3.55.0.

| Metric | Result |
|---|---:|
| In-process throughput | 6,003 replies/sec |
| Processing latency | 166.6 µs |
| Live average RTT | 0.379 ms |
| Live packet loss (5 packets) | 0% |

Reproduce with `make bench`.

## limitations

IPv4 only. Does not support fragmentation, IP options,
or ICMP message types other than echo requests

## license

Zero-Clause BSD (0BSD).
