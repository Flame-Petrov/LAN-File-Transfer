#!/usr/bin/env python3
"""
Receiver: waits for an incoming file or directory over the local network
and saves it to the directory where this script is running.

Usage:
    python receiver.py [--port 5001] [--host 0.0.0.0]
"""

import argparse
import os
import socket
import struct
import sys

CHUNK = 1024 * 1024  # 1 MB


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
    raw_len = recv_exact(conn, 4)
    (length,) = struct.unpack(">I", raw_len)
    return recv_exact(conn, length)


def human(n):
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.1f}{unit}"
        n /= 1024
    return f"{n:.1f}PB"


def receive_one_file(conn, base_dir):
    """Receive a single file entry: relative path, size, then data."""
    rel_path = recv_msg(conn).decode("utf-8")
    (size,) = struct.unpack(">Q", recv_exact(conn, 8))

    # Prevent path traversal; keep paths inside base_dir.
    safe_rel = os.path.normpath(rel_path).lstrip(os.sep)
    if safe_rel.startswith(".." + os.sep) or safe_rel == "..":
        raise ValueError(f"Unsafe path rejected: {rel_path}")
    dest = os.path.join(base_dir, safe_rel)

    os.makedirs(os.path.dirname(dest) or ".", exist_ok=True)

    received = 0
    with open(dest, "wb") as f:
        while received < size:
            chunk = conn.recv(min(CHUNK, size - received))
            if not chunk:
                raise ConnectionError("Connection lost during file transfer")
            f.write(chunk)
            received += len(chunk)
            pct = (received / size * 100) if size else 100
            print(
                f"\r  {safe_rel}: {human(received)}/{human(size)} ({pct:5.1f}%)",
                end="",
                flush=True,
            )
    print()  # newline after progress
    return dest


def main():
    parser = argparse.ArgumentParser(description="Receive files over the local network.")
    parser.add_argument("--port", type=int, default=5001, help="Port to listen on")
    parser.add_argument("--host", default="0.0.0.0", help="Address to bind")
    args = parser.parse_args()

    base_dir = os.path.dirname(os.path.abspath(__file__))

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.host, args.port))
    srv.listen(1)

    # Show this machine's LAN IP so you know what to type on the sender.
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        my_ip = s.getsockname()[0]
        s.close()
    except Exception:
        my_ip = "<this machine's IP>"

    print(f"Receiver ready. Listening on {my_ip}:{args.port}")
    print(f"Files will be saved under: {base_dir}")
    print("Waiting for a connection... (Ctrl+C to stop)")

    try:
        while True:
            conn, addr = srv.accept()
            print(f"\nConnection from {addr[0]}:{addr[1]}")
            try:
                # Header: name of the transfer + number of file entries.
                name = recv_msg(conn).decode("utf-8")
                (count,) = struct.unpack(">I", recv_exact(conn, 4))
                kind = "directory" if count > 1 or "/" in name else "file"
                print(f"Receiving '{name}' ({count} item(s))...")

                for i in range(count):
                    print(f"[{i + 1}/{count}]", end=" ")
                    receive_one_file(conn, base_dir)

                print(f"Done. Saved '{name}' to {base_dir}")
            except Exception as e:
                print(f"\nTransfer failed: {e}")
            finally:
                conn.close()
    except KeyboardInterrupt:
        print("\nReceiver stopped.")
    finally:
        srv.close()


if __name__ == "__main__":
    main()
