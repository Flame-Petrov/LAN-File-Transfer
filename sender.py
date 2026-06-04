#!/usr/bin/env python3
"""
Sender: sends a file or an entire directory to a receiver on the same network.

Run it and answer the two prompts:
    Type the ip and the port of the receiver => 192.168.1.25:5001
    Path to the file or directory to send => /home/me/big_video.mkv
"""

import os
import socket
import struct
import sys

CHUNK = 1024 * 1024  # 1 MB


def send_msg(conn, payload: bytes):
    """Send a length-prefixed message (4-byte big-endian length + payload)."""
    conn.sendall(struct.pack(">I", len(payload)) + payload)


def human(n):
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.1f}{unit}"
        n /= 1024
    return f"{n:.1f}PB"


def gather_files(path):
    """
    Return (transfer_name, [(absolute_path, relative_path), ...]).
    For a single file the relative path is just its basename.
    For a directory, relative paths are kept under the directory name.
    """
    path = os.path.abspath(path)
    if os.path.isfile(path):
        return os.path.basename(path), [(path, os.path.basename(path))]

    if os.path.isdir(path):
        root_name = os.path.basename(path.rstrip(os.sep))
        entries = []
        for dirpath, _, filenames in os.walk(path):
            for fn in filenames:
                ap = os.path.join(dirpath, fn)
                rel = os.path.join(root_name, os.path.relpath(ap, path))
                entries.append((ap, rel))
        return root_name, entries

    raise FileNotFoundError(f"No such file or directory: {path}")


def send_one_file(conn, abs_path, rel_path):
    size = os.path.getsize(abs_path)
    send_msg(conn, rel_path.replace(os.sep, "/").encode("utf-8"))
    conn.sendall(struct.pack(">Q", size))

    sent = 0
    with open(abs_path, "rb") as f:
        while True:
            chunk = f.read(CHUNK)
            if not chunk:
                break
            conn.sendall(chunk)
            sent += len(chunk)
            pct = (sent / size * 100) if size else 100
            print(
                f"\r  Transferring {rel_path}: {human(sent)}/{human(size)} ({pct:5.1f}%)",
                end="",
                flush=True,
            )
    print()


def parse_ip_port(text):
    """Parse 'ip:port' into (ip, port)."""
    text = text.strip()
    if ":" not in text:
        raise ValueError("Expected format ip:port (e.g. 192.168.1.25:5001)")
    ip, port_str = text.rsplit(":", 1)
    ip = ip.strip()
    if not ip:
        raise ValueError("IP address is missing")
    if not port_str.strip().isdigit():
        raise ValueError(f"Invalid port: {port_str!r}")
    port = int(port_str)
    if not (0 < port < 65536):
        raise ValueError(f"Port out of range: {port}")
    return ip, port


def main():
    while True:
        try:
            ip, port = parse_ip_port(input("Type the ip and the port of the receiver => "))
            break
        except ValueError as e:
            print(f"  {e}")

    path = input("Path to the file or directory to send => ").strip()

    try:
        name, entries = gather_files(path)
    except FileNotFoundError as e:
        print(e)
        sys.exit(1)

    if not entries:
        print("Nothing to send (directory is empty).")
        sys.exit(1)

    total = sum(os.path.getsize(ap) for ap, _ in entries)
    print(f"Connecting to {ip}:{port}...")

    conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        conn.connect((ip, port))
    except OSError as e:
        print(f"Could not connect: {e}")
        print("Make sure the receiver is running and the IP/port are correct.")
        sys.exit(1)

    try:
        send_msg(conn, name.encode("utf-8"))
        conn.sendall(struct.pack(">I", len(entries)))

        print(f"==> Transferring '{name}' ({len(entries)} file(s), {human(total)}) ...")
        for i, (ap, rel) in enumerate(entries, 1):
            print(f"[{i}/{len(entries)}]")
            send_one_file(conn, ap, rel)

        print(f"==> Transfer complete: '{name}' sent successfully.")
    except Exception as e:
        print(f"\nTransfer failed: {e}")
        sys.exit(1)
    finally:
        conn.close()


if __name__ == "__main__":
    main()
