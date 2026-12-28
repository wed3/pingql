PYTHON ?= python3

.PHONY: bench up run down live

bench:
	$(PYTHON) benchmark.py

up:
	sudo ip tuntap add dev pingql mode tun user "$$(id -un)"
	sudo ip addr add 192.0.2.1/30 dev pingql
	sudo ip link set dev pingql mtu 1500 up

run:
	$(PYTHON) pingql.py

down:
	sudo ip tuntap del dev pingql mode tun

live:
	bash live.sh
