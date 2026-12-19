#!/usr/bin/python3
"""Fileless-execution *simulator*: copies /bin/true into an anonymous memfd
and executes it from there, the way in-memory loaders run payloads that never
touch disk. The program run is /bin/true."""
import os

fd = os.memfd_create("lab-payload", 0)
with open("/bin/true", "rb") as src:
    os.write(fd, src.read())
os.execv(f"/proc/self/fd/{fd}", ["lab-payload"])
