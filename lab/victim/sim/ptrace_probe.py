#!/usr/bin/python3
"""ptrace *simulator* for detection tests.

Starts its own `sleep` child, attaches to it with PTRACE_ATTACH, reads one
word with PTRACE_PEEKDATA and writes the *same* word back with
PTRACE_POKEDATA (so memory is unchanged), then detaches. With --mem it also
reads 8 bytes through /proc/<pid>/mem. The child is killed at the end.
"""
import ctypes
import os
import signal
import subprocess
import sys

PTRACE_PEEKDATA, PTRACE_POKEDATA, PTRACE_ATTACH, PTRACE_DETACH = 2, 5, 16, 17

libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.restype = ctypes.c_long
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]

child = subprocess.Popen(["sleep", "30"])
pid = child.pid
try:
    with open(f"/proc/{pid}/maps") as f:
        addr = int(f.readline().split("-")[0], 16)

    if libc.ptrace(PTRACE_ATTACH, pid, None, None) != 0:
        print("attach failed:", os.strerror(ctypes.get_errno()))
        sys.exit(0)
    os.waitpid(pid, 0)
    ctypes.set_errno(0)
    word = libc.ptrace(PTRACE_PEEKDATA, pid, ctypes.c_void_p(addr), None)
    libc.ptrace(PTRACE_POKEDATA, pid, ctypes.c_void_p(addr), ctypes.c_void_p(word & (2**64 - 1)))
    if "--mem" in sys.argv:
        with open(f"/proc/{pid}/mem", "rb") as m:
            m.seek(addr)
            m.read(8)
    libc.ptrace(PTRACE_DETACH, pid, None, None)
    print("peeked and restored one word at", hex(addr))
finally:
    child.send_signal(signal.SIGKILL)
    child.wait()
