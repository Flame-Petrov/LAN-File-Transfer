#!/usr/bin/env python3
"""
Receiver: waits for an incoming file or directory over the local network
and saves it under a 'received' folder next to this script.

Usage:
    python receiver.py [--port 5001] [--host IP] [--dest DIR] [--password] [--yes]
"""

import argparse
import getpass
import hashlib
import hmac
import os
import shutil
import socket
import struct
import time

CHUNK = 1024 * 1024  # 1 MB
MAGIC = b"LFT2"  # protocol identifier + version
MAX_MSG = 64 * 1024  # longest name/path accepted from a sender
TIMEOUT = 60  # seconds of silence before a transfer is aborted

# Status codes sent back to the sender (must match sender.py).
OK, REJECTED, AUTH_FAILED, CHECKSUM_FAILED, NO_SPACE, ERROR = range(6)

ENTRY_FILE, ENTRY_DIR = b"F", b"D"

WINDOWS_RESERVED = {"CON", "PRN", "AUX", "NUL"} | {
    f"{dev}{i}" for dev in ("COM", "LPT") for i in range(1, 10)
}


def recv_exact(conn, n):
    """Read exactly n bytes from the socket or raise."""
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Connection closed before all data received")
        buf.extend(chunk)
    return bytes(buf)


def recv_msg(conn):
    """Read a length-prefixed message (4-byte big-endian length + payload)."""
    (length,) = struct.unpack(">I", recv_exact(conn, 4))
    if length > MAX_MSG:
        raise ValueError(f"Message too long ({length} bytes)")
    return recv_exact(conn, length)


def send_status(conn, code):
    conn.sendall(bytes([code]))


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
                f"\r  {self.label}: {human(self.done)}/{human(self.total)} ({pct:5.1f}%)",
                end="",
                flush=True,
            )

    def finish(self):
        print()


def check_component(part):
    """Raise ValueError unless `part` is a plain file/directory name."""
    if part in ("", ".", "..") or any(c in part for c in '\\/:\0'):
        raise ValueError(f"Unsafe path component rejected: {part!r}")
    if any(ord(c) < 32 for c in part):
        raise ValueError(f"Control character in name rejected: {part!r}")
    if os.name == "nt":
        if any(c in part for c in '<>"|?*') or part != part.rstrip(" ."):
            raise ValueError(f"Name not valid on Windows: {part!r}")
        if part.split(".")[0].upper() in WINDOWS_RESERVED:
            raise ValueError(f"Reserved Windows device name rejected: {part!r}")


def safe_path(base, parts):
    """Join validated components onto base and make sure the result stays inside it."""
    for part in parts:
        check_component(part)
    dest = os.path.join(base, *parts)
    real_base = os.path.realpath(base)
    if os.path.commonpath([os.path.realpath(dest), real_base]) != real_base:
        raise ValueError(f"Path escapes the destination folder: {'/'.join(parts)!r}")
    return dest


def unique_name(base, name):
    """Return `name`, or 'name (1)', 'name (2)', ... if it already exists in base."""
    stem, ext = os.path.splitext(name)
    candidate, i = name, 0
    while os.path.lexists(os.path.join(base, candidate)) or os.path.lexists(
        os.path.join(base, candidate + ".part")
    ):
        i += 1
        candidate = f"{stem} ({i}){ext}"
    return candidate


def authenticate(conn, password):
    """Check the protocol header and, if a password is set, a challenge-response."""
    if recv_exact(conn, len(MAGIC)) != MAGIC:
        raise ValueError("Not a compatible sender (protocol mismatch)")
    if password is None:
        conn.sendall(b"\0")
    else:
        nonce = os.urandom(32)
        conn.sendall(b"\1" + nonce)
        expected = hmac.new(password.encode("utf-8"), nonce, hashlib.sha256).digest()
        if not hmac.compare_digest(recv_exact(conn, 32), expected):
            send_status(conn, AUTH_FAILED)
            raise PermissionError("Sender gave a wrong password")
    send_status(conn, OK)


def receive_file(conn, dest, size, label):
    """Receive `size` bytes plus a SHA-256 digest into dest (via a .part file)."""
    part = dest + ".part"
    digest = hashlib.sha256()
    progress = Progress(label, size)
    progress.update(0)
    try:
        with open(part, "wb") as f:
            remaining = size
            while remaining:
                chunk = conn.recv(min(CHUNK, remaining))
                if not chunk:
                    raise ConnectionError("Connection lost during file transfer")
                f.write(chunk)
                digest.update(chunk)
                remaining -= len(chunk)
                progress.update(len(chunk))
        progress.finish()
        verified = hmac.compare_digest(digest.digest(), recv_exact(conn, 32))
        if verified:
            os.replace(part, dest)
    finally:
        # Never leave partial or corrupt data behind.
        if os.path.exists(part):
            os.remove(part)
    if not verified:
        send_status(conn, CHECKSUM_FAILED)
        raise ValueError(f"Checksum mismatch for {os.path.basename(dest)!r}; file discarded")
    send_status(conn, OK)


def handle_transfer(conn, addr, base, password, auto_accept):
    authenticate(conn, password)

    # Header: name of the transfer, total bytes, number of entries.
    name = recv_msg(conn).decode("utf-8")
    total, count = struct.unpack(">QI", recv_exact(conn, 12))
    check_component(name)

    print(f"Incoming {name!r}: {count} item(s), {human(total)} from {addr[0]}")
    if shutil.disk_usage(base).free < total:
        send_status(conn, NO_SPACE)
        print("Rejected: not enough free disk space.")
        return
    if not auto_accept and input("Accept? [y/N] ").strip().lower() not in ("y", "yes"):
        send_status(conn, REJECTED)
        print("Rejected.")
        return

    root = unique_name(base, name)
    if root != name:
        print(f"{name!r} already exists; saving as {root!r}")
    send_status(conn, OK)

    remaining = total
    files_done = 0
    for _ in range(count):
        kind = recv_exact(conn, 1)
        parts = recv_msg(conn).decode("utf-8").split("/")
        if parts[0] != name:
            raise ValueError(f"Entry outside the announced transfer: {'/'.join(parts)!r}")
        dest = safe_path(base, [root] + parts[1:])

        if kind == ENTRY_DIR:
            os.makedirs(dest, exist_ok=True)
            send_status(conn, OK)
        elif kind == ENTRY_FILE:
            (size,) = struct.unpack(">Q", recv_exact(conn, 8))
            if size > remaining:
                raise ValueError("Sender exceeded the announced total size")
            remaining -= size
            if os.path.lexists(dest):
                raise ValueError(f"Duplicate entry: {'/'.join(parts)!r}")
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            files_done += 1
            receive_file(conn, dest, size, f"[{files_done}] {'/'.join(parts[1:]) or root}")
        else:
            raise ValueError(f"Unknown entry type {kind!r}")

    print(f"Done. Saved {root!r} to {base} (all files verified)")


def detect_lan_ip():
    """Best guess at this machine's LAN IPv4 address (no packets are sent)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except OSError:
        return None


def main():
    parser = argparse.ArgumentParser(description="Receive files over the local network.")
    parser.add_argument("--port", type=int, default=5001, help="Port to listen on (default 5001)")
    parser.add_argument(
        "--host",
        help="Address to bind (default: this machine's LAN IP; use 0.0.0.0 for all interfaces)",
    )
    parser.add_argument(
        "--dest", help="Folder to save into (default: 'received' next to this script)"
    )
    parser.add_argument(
        "--password", action="store_true", help="Prompt for a password senders must know"
    )
    parser.add_argument(
        "--yes", action="store_true", help="Accept transfers without asking (use with --password)"
    )
    args = parser.parse_args()

    base = os.path.abspath(
        args.dest or os.path.join(os.path.dirname(os.path.abspath(__file__)), "received")
    )
    os.makedirs(base, exist_ok=True)

    password = None
    if args.password:
        password = getpass.getpass("Password senders must enter: ")
        if not password:
            parser.error("the password cannot be empty")

    lan_ip = detect_lan_ip()
    host = args.host or lan_ip or "0.0.0.0"
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    try:
        srv = socket.create_server((host, args.port), family=family)
    except OSError as e:
        parser.exit(1, f"Could not listen on {host}:{args.port}: {e}\n")

    shown = (lan_ip or "<this machine's IP>") if host in ("0.0.0.0", "::") else host
    print(f"Receiver ready. Listening on {shown}:{args.port}")
    print(f"Files will be saved under: {base}")
    if password:
        print("Password required.")
    print("Waiting for a connection... (Ctrl+C to stop)")

    with srv:
        try:
            while True:
                conn, addr = srv.accept()
                print(f"\nConnection from {addr[0]}:{addr[1]}")
                conn.settimeout(TIMEOUT)
                with conn:
                    try:
                        handle_transfer(conn, addr, base, password, args.yes)
                    except Exception as e:
                        print(f"\nTransfer failed: {e}")
                        try:
                            send_status(conn, ERROR)
                        except OSError:
                            pass
        except KeyboardInterrupt:
            print("\nReceiver stopped.")


if __name__ == "__main__":
    main()
