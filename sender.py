#!/usr/bin/env python3
"""
Sender: sends a file or an entire directory to a receiver on the same network.

Run it and answer the two prompts:
    Type the ip and the port of the receiver => 192.168.1.25:5001
    Path to the file or directory to send => /home/me/big_video.mkv
"""

import getpass
import hashlib
import hmac
import os
import socket
import struct
import sys
import time

CHUNK = 1024 * 1024  # 1 MB
MAGIC = b"LFT2"  # protocol identifier + version
TIMEOUT = 60  # seconds of silence before a transfer is aborted

# Status codes sent back by the receiver (must match receiver.py).
OK, REJECTED, AUTH_FAILED, CHECKSUM_FAILED, NO_SPACE, ERROR = range(6)
STATUS_TEXT = {
    REJECTED: "the receiver declined the transfer",
    AUTH_FAILED: "wrong password",
    CHECKSUM_FAILED: "checksum mismatch (data was corrupted in transit)",
    NO_SPACE: "not enough free disk space on the receiver",
    ERROR: "the receiver reported an error (see its console)",
}

ENTRY_FILE, ENTRY_DIR = b"F", b"D"


class TransferError(Exception):
    pass


def recv_exact(conn, n):
    """Read exactly n bytes from the socket or raise."""
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Connection closed by the receiver")
        buf.extend(chunk)
    return bytes(buf)


def send_msg(conn, payload: bytes):
    """Send a length-prefixed message (4-byte big-endian length + payload)."""
    conn.sendall(struct.pack(">I", len(payload)) + payload)


def expect_ok(conn):
    code = recv_exact(conn, 1)[0]
    if code != OK:
        raise TransferError(STATUS_TEXT.get(code, f"unknown status {code}"))


def human(n):
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.1f}{unit}"
        n /= 1024
    return f"{n:.1f}PB"


class Progress:
    """Single-line progress display, redrawn at most every 0.2 s."""

    def __init__(self, label, total):
        self.label, self.total, self.done, self.last = label, total, 0, 0.0

    def update(self, n):
        self.done += n
        now = time.monotonic()
        if now - self.last >= 0.2 or self.done >= self.total:
            self.last = now
            pct = (self.done / self.total * 100) if self.total else 100
            print(
                f"\r  Transferring {self.label}: {human(self.done)}/{human(self.total)} ({pct:5.1f}%)",
                end="",
                flush=True,
            )

    def finish(self):
        print()


def gather_entries(path):
    """
    Return (transfer_name, [(kind, absolute_path, relative_path, size), ...]).
    Relative paths use '/' and start with the transfer name. Directories are
    listed too, so empty ones are recreated. Symlinks are skipped, not followed.
    """
    path = os.path.abspath(path)
    name = os.path.basename(path)
    if not name:
        raise ValueError("Cannot send a whole drive/filesystem root; pick a folder inside it")

    if os.path.isfile(path):
        return name, [(ENTRY_FILE, path, name, os.path.getsize(path))]

    if os.path.isdir(path):
        entries = []

        def warn(err):
            print(f"  Skipping unreadable folder: {err}")

        for dirpath, dirnames, filenames in os.walk(path, onerror=warn):
            rel_dir = os.path.relpath(dirpath, path)
            rel_dir = name if rel_dir == "." else f"{name}/{rel_dir.replace(os.sep, '/')}"
            entries.append((ENTRY_DIR, dirpath, rel_dir, 0))

            for d in [d for d in dirnames if os.path.islink(os.path.join(dirpath, d))]:
                print(f"  Skipping symlink: {rel_dir}/{d}")
            dirnames[:] = sorted(d for d in dirnames if not os.path.islink(os.path.join(dirpath, d)))

            for fn in sorted(filenames):
                ap = os.path.join(dirpath, fn)
                if os.path.islink(ap) or not os.path.isfile(ap):
                    print(f"  Skipping symlink/special file: {rel_dir}/{fn}")
                    continue
                entries.append((ENTRY_FILE, ap, f"{rel_dir}/{fn}", os.path.getsize(ap)))
        return name, entries

    raise FileNotFoundError(f"No such file or directory: {path}")


def send_file_data(conn, abs_path, rel_path, size):
    """Send exactly `size` bytes of the file, then its SHA-256 digest."""
    digest = hashlib.sha256()
    progress = Progress(rel_path, size)
    progress.update(0)
    with open(abs_path, "rb") as f:
        remaining = size
        while remaining:
            chunk = f.read(min(CHUNK, remaining))
            if not chunk:
                raise TransferError(f"{rel_path} shrank while being sent")
            conn.sendall(chunk)
            digest.update(chunk)
            remaining -= len(chunk)
            progress.update(len(chunk))
        grew = f.read(1)
    progress.finish()
    if grew:
        raise TransferError(f"{rel_path} grew while being sent")
    conn.sendall(digest.digest())


def authenticate(conn):
    """Send the protocol header and answer the password challenge if required."""
    conn.sendall(MAGIC)
    if recv_exact(conn, 1) == b"\1":
        nonce = recv_exact(conn, 32)
        password = getpass.getpass("The receiver requires a password: ")
        conn.sendall(hmac.new(password.encode("utf-8"), nonce, hashlib.sha256).digest())
    expect_ok(conn)


def parse_ip_port(text):
    """Parse 'ip:port' or '[ipv6]:port' into (ip, port)."""
    text = text.strip()
    if text.startswith("["):
        ip, sep, port_str = text[1:].partition("]:")
        if not sep:
            raise ValueError("Expected format [ipv6]:port (e.g. [fe80::1]:5001)")
    else:
        ip, sep, port_str = text.rpartition(":")
        if not sep:
            raise ValueError("Expected format ip:port (e.g. 192.168.1.25:5001)")
        if ":" in ip:
            raise ValueError("Wrap IPv6 addresses in brackets, e.g. [fe80::1]:5001")
    ip = ip.strip()
    if not ip:
        raise ValueError("IP address is missing")
    if not port_str.strip().isdigit():
        raise ValueError(f"Invalid port: {port_str!r}")
    port = int(port_str)
    if not (0 < port < 65536):
        raise ValueError(f"Port out of range: {port}")
    return ip, port


def send_all(conn, name, entries, total):
    authenticate(conn)
    send_msg(conn, name.encode("utf-8"))
    conn.sendall(struct.pack(">QI", total, len(entries)))

    print("Waiting for the receiver to accept...")
    conn.settimeout(None)  # a person may be answering the prompt
    expect_ok(conn)
    conn.settimeout(TIMEOUT)

    n_files = sum(1 for e in entries if e[0] == ENTRY_FILE)
    print(f"==> Transferring '{name}' ({n_files} file(s), {human(total)}) ...")
    i = 0
    for kind, ap, rel, size in entries:
        conn.sendall(kind)
        send_msg(conn, rel.encode("utf-8"))
        if kind == ENTRY_FILE:
            i += 1
            print(f"[{i}/{n_files}]")
            conn.sendall(struct.pack(">Q", size))
            send_file_data(conn, ap, rel, size)
        expect_ok(conn)


def main():
    while True:
        try:
            ip, port = parse_ip_port(input("Type the ip and the port of the receiver => "))
            break
        except ValueError as e:
            print(f"  {e}")

    # Strip quotes that Windows adds when a path is dragged into the terminal.
    path = input("Path to the file or directory to send => ").strip().strip('"')

    try:
        name, entries = gather_entries(path)
    except (OSError, ValueError) as e:
        print(e)
        sys.exit(1)

    total = sum(size for _, _, _, size in entries)
    print(f"Connecting to {ip}:{port}...")

    try:
        conn = socket.create_connection((ip, port), timeout=10)
    except OSError as e:
        print(f"Could not connect: {e}")
        print("Make sure the receiver is running and the IP/port are correct.")
        sys.exit(1)

    with conn:
        conn.settimeout(TIMEOUT)
        try:
            send_all(conn, name, entries, total)
        except socket.timeout:
            print("\nTransfer failed: the receiver stopped responding "
                  "(is it running the same version of this tool?)")
            sys.exit(1)
        except (OSError, ValueError, TransferError) as e:
            print(f"\nTransfer failed: {e}")
            sys.exit(1)

    print(f"==> Transfer complete: '{name}' sent and verified.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nCancelled.")
        sys.exit(130)
