#!/usr/bin/python3
"""Crypto-miner *simulator* for detection tests.

Behaves like a dropped miner from the kernel's point of view: it runs from a
temp directory, opens a TCP connection to a "pool", and pins a CPU core. It
mines nothing - the loop is plain arithmetic, and the "pool" is the lab
listener, which only answers one line.

usage: fake_miner.py <pool-host> <pool-port> <seconds> [extra args ignored]
"""
import socket
import sys
import time

host, port, seconds = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
s = socket.create_connection((host, port), timeout=5)
s.sendall(b'{"id":1,"method":"login","params":{"login":"lab","agent":"sim"}}\n')
s.recv(256)

end = time.time() + seconds
x = 0
while time.time() < end:
    for i in range(200000):
        x = (x * 31 + i) & 0xFFFFFFFF
s.close()
