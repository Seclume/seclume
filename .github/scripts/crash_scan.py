#!/usr/bin/env python3
"""Looks for a password in a process's memory or in files it left behind.

    crash_scan.py mem  PID  SECRET_FILE    the readable mappings of /proc/PID/mem
    crash_scan.py file PATH SECRET_FILE    a core dump, an hs_err file, a log

The password is read from SECRET_FILE and never printed: a hit is reported
by where it is - the mapping or the file, and the offset - and by the form it
was found in. The forms are the ones a driver could leave it in:

    utf-8       the bytes as typed (also Java's compact Latin-1 String)
    utf-16le    a Java String of other characters, a SQL Server login
    tds         SQL Server's LOGIN7 scrambling of the UTF-16LE bytes
    hmac-ipad   the password as an HMAC key: XOR 0x36 ...
    hmac-opad   ... and XOR 0x5c, both one step from the password

Exit status: 0 nothing found, 10 found, 2 could not read at all (for mem: no
permission - which is what a process that closed itself to others should
give a reader without CAP_SYS_PTRACE). The number of bytes read is printed,
so that "nothing found" cannot hide "nothing read".
"""

import os
import re
import sys

CHUNK = 1 << 20


def forms(secret: bytes) -> dict:
    utf16 = secret.decode("utf-8").encode("utf-16-le")
    # LOGIN7: every byte's nibbles swapped, then XOR 0xA5.
    tds = bytes((((b << 4) & 0xF0) | (b >> 4)) ^ 0xA5 for b in utf16)
    # An HMAC keyed with it holds the key XOR 0x36 and XOR 0x5c (RFC 2104):
    # one XOR from the password, so as good as the password.
    ipad = bytes(b ^ 0x36 for b in secret)
    opad = bytes(b ^ 0x5C for b in secret)
    return {"utf-8": secret, "utf-16le": utf16, "tds": tds, "hmac-ipad": ipad, "hmac-opad": opad}


def search(data: bytes, wanted: dict, where: str, base: int, hits: list) -> None:
    for name, needle in wanted.items():
        start = 0
        while True:
            at = data.find(needle, start)
            if at < 0:
                break
            hits.append(f"{name} in {where} at 0x{base + at:x}")
            start = at + 1


def scan_stream(read, size_hint, wanted: dict, where: str, hits: list) -> int:
    """Reads in chunks, overlapping by the longest needle, so nothing falls between two."""
    longest = max(len(n) for n in wanted.values())
    total = 0
    tail = b""
    offset = 0
    while True:
        chunk = read(CHUNK)
        if not chunk:
            break
        data = tail + chunk
        search(data, wanted, where, offset - len(tail), hits)
        total += len(chunk)
        offset += len(chunk)
        tail = data[-(longest - 1):] if longest > 1 else b""
    return total


def scan_mem(pid: int, wanted: dict, hits: list) -> int:
    try:
        maps = open(f"/proc/{pid}/maps").read().splitlines()
        mem = open(f"/proc/{pid}/mem", "rb", buffering=0)
    except PermissionError as e:
        print(f"cannot read /proc/{pid}: {e.strerror}")
        sys.exit(2)
    total = 0
    unreadable = 0
    longest = max(len(n) for n in wanted.values())
    for line in maps:
        m = re.match(r"([0-9a-f]+)-([0-9a-f]+) (\S+) \S+ \S+ \S+\s*(.*)", line)
        if not m or "r" not in m.group(3):
            continue
        start, end, path = int(m.group(1), 16), int(m.group(2), 16), m.group(4) or "[anon]"
        if path == "[vvar]" or path == "[vsyscall]":
            continue
        where = f"{path} {m.group(1)}-{m.group(2)} {m.group(3)}"
        at = start
        tail = b""
        while at < end:
            try:
                mem.seek(at)
                chunk = mem.read(min(CHUNK, end - at))
            except OSError:
                # memfd_secret pages, guard pages: not readable even here.
                unreadable += end - at
                break
            if not chunk:
                break
            data = tail + chunk
            search(data, wanted, where, at - len(tail), hits)
            total += len(chunk)
            at += len(chunk)
            tail = data[-(longest - 1):] if longest > 1 else b""
    print(f"read {total} bytes of {pid}'s memory, {unreadable} bytes could not be read")
    return total


def main() -> None:
    if len(sys.argv) != 4 or sys.argv[1] not in ("mem", "file"):
        print(__doc__)
        sys.exit(64)
    with open(sys.argv[3], "rb") as f:
        secret = f.read().strip()
    if len(secret) < 8:
        print("the secret is too short to search for without false hits")
        sys.exit(64)
    wanted = forms(secret)
    hits = []
    if sys.argv[1] == "mem":
        total = scan_mem(int(sys.argv[2]), wanted, hits)
    else:
        path = sys.argv[2]
        with open(path, "rb") as f:
            total = scan_stream(f.read, os.path.getsize(path), wanted, path, hits)
        print(f"read {total} bytes of {path}")
    if total == 0:
        print("nothing was read")
        sys.exit(2)
    for hit in hits[:50]:
        print("FOUND " + hit)
    sys.exit(10 if hits else 0)


if __name__ == "__main__":
    main()
