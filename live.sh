#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
sudo -v
sudo ip tuntap add dev pingql mode tun user "$(id -un)"
trap 'sudo ip tuntap del dev pingql mode tun' EXIT
sudo ip addr add 192.0.2.1/30 dev pingql
sudo ip link set dev pingql mtu 1500 up
python3 pingql.py
