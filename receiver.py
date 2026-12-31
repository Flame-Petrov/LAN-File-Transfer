#!/usr/bin/env python3
"""
Receiver: waits for an incoming file or directory over the local network
and saves it under a 'received' folder next to this script.

Supports Wi-Fi network reporting and automatic transfer resume on disconnect.

Usage:
    python receiver.py [--port 5001] [--host IP] [--dest DIR] [--password] [--yes]
"""

import argparse
import getpass
import hashlib
import hmac
import json
import os
import shutil
import socket
import stat
import struct
import time
import zipfile

from wifi_utils import detect_lan_ip, enable_keepalive, format_wifi, get_wifi_ssid

CHUNK = 1024 * 1024  # 1 MB
MAGIC = b"LFT3"  # protocol identifier + version (Wi-Fi + resume)
MAX_MSG = 64 * 1024  # longest name/path accepted from a sender
TIMEOUT = 15  # seconds of silence before a transfer is considered dropped
WIFI_POLL_INTERVAL = 5.0  # seconds between Wi-Fi status checks while idle
SESSIONS_DIR = ".lft_sessions"
STATE_SAVE_EVERY = 4 * CHUNK  # persist partial offset every 4 MB

# Status codes sent back to the sender (must match sender.py).
OK, REJECTED, AUTH_FAILED, CHECKSUM_FAILED, NO_SPACE, ERROR = range(6)

# Per-file resume negotiation codes (must match sender.py).
FILE_NEED, FILE_DONE = 10, 11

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


def send_msg(conn, payload: bytes):
    """Send a length-prefixed message (4-byte big-endian length + payload)."""
    conn.sendall(struct.pack(">I", len(payload)) + payload)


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

    def __init__(self, label, total, initial=0):
        self.label, self.total, self.done, self.last = label, total, initial, 0.0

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


def _win_long_path(path):
    """Prefix long Windows paths with \\\\?\\ so MAX_PATH (260 chars) does not fail."""
    if os.name != "nt":
        return path
    abs_path = os.path.abspath(path)
    if len(abs_path) < 240 or abs_path.startswith("\\\\?\\"):
        return abs_path
    if abs_path.startswith("\\\\"):
        return "\\\\?\\UNC\\" + abs_path[2:]
    return "\\\\?\\" + abs_path


def extract_zip_safely(zip_path, base):
    """
    Safely extract a received .zip archive into a new folder next to it in `base`.
    Handles UTF-8 filenames and long Windows paths that Windows Explorer rejects,
    while blocking Zip Slip traversal, symlinks, and oversized archives.
    Returns the extraction directory path on success, or None if skipped/failed.
    """
    if not zipfile.is_zipfile(zip_path):
        return None

    stem = os.path.splitext(os.path.basename(zip_path))[0] or "extracted"
    out_name = unique_name(base, stem)
    extract_dir = safe_path(base, [out_name])
    created_dir = False

    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            infos = zf.infolist()
            plan = []
            total_uncompressed = 0

            for info in infos:
                raw = info.filename.replace("\\", "/")
                is_dir = info.is_dir() or raw.endswith("/")
                trimmed = raw[:-1] if raw.endswith("/") else raw
                if not trimmed:
                    continue
                if stat.S_ISLNK(info.external_attr >> 16):
                    continue
                parts = trimmed.split("/")
                target = safe_path(extract_dir, parts)
                if not is_dir:
                    total_uncompressed += info.file_size
                plan.append((info, is_dir, target))

            if shutil.disk_usage(base).free < total_uncompressed:
                raise ValueError("not enough free disk space to extract")

            os.makedirs(_win_long_path(extract_dir), exist_ok=True)
            created_dir = True

            extracted_files = 0
            for info, is_dir, target in plan:
                long_target = _win_long_path(target)
                if is_dir:
                    os.makedirs(long_target, exist_ok=True)
                    continue
                os.makedirs(_win_long_path(os.path.dirname(target)), exist_ok=True)
                written = 0
                with zf.open(info, "r") as src, open(long_target, "wb") as dst:
                    while True:
                        chunk = src.read(CHUNK)
                        if not chunk:
                            break
                        written += len(chunk)
                        if written > info.file_size:
                            raise ValueError(f"ZIP entry exceeded declared size: {info.filename!r}")
                        dst.write(chunk)
                extracted_files += 1

        print(
            f"  Auto-extracted {os.path.basename(zip_path)!r} -> {out_name!r} "
            f"({extracted_files} file(s))"
        )
        return extract_dir
    except (ValueError, OSError, zipfile.BadZipFile, RuntimeError) as e:
        if created_dir:
            shutil.rmtree(_win_long_path(extract_dir), ignore_errors=True)
        print(f"  Skipped auto-extract for {os.path.basename(zip_path)!r}: {e}")
        return None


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


def validate_transfer_id(tid):
    if len(tid) != 32 or any(c not in "0123456789abcdef" for c in tid):
        raise ValueError(f"Invalid transfer ID: {tid!r}")


def session_file_path(base, tid):
    return os.path.join(base, SESSIONS_DIR, f"{tid}.json")


def load_session(base, tid):
    path = session_file_path(base, tid)
    if not os.path.isfile(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return None


def save_session(base, tid, state):
    sdir = os.path.join(base, SESSIONS_DIR)
    os.makedirs(sdir, exist_ok=True)
    path = session_file_path(base, tid)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)
    os.replace(tmp, path)


def delete_session(base, tid):
    path = session_file_path(base, tid)
    try:
        os.remove(path)
    except FileNotFoundError:
        pass
    try:
        os.rmdir(os.path.join(base, SESSIONS_DIR))
    except OSError:
        pass


def bytes_already_on_disk(base, state):
    """Estimate bytes already saved for an interrupted transfer."""
    saved = 0
    root = state["root"]
    for rel in state.get("completed_files", []):
        parts = rel.split("/")
        try:
            p = safe_path(base, [root] + parts[1:])
            if os.path.isfile(p):
                saved += os.path.getsize(p)
        except ValueError:
            pass
    for rel in state.get("partial", {}):
        parts = rel.split("/")
        try:
            p = safe_path(base, [root] + parts[1:]) + ".part"
            if os.path.isfile(p):
                saved += os.path.getsize(p)
        except ValueError:
            pass
    return saved


def hash_file_prefix(path, length):
    """Compute SHA-256 over the first `length` bytes of `path`."""
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        remaining = length
        while remaining:
            chunk = f.read(min(CHUNK, remaining))
            if not chunk:
                raise OSError("Partial file shorter than expected")
            digest.update(chunk)
            remaining -= len(chunk)
    return digest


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


def exchange_wifi_info(conn):
    """Exchange Wi-Fi SSID names with the sender and display them."""
    sender_ssid = recv_msg(conn).decode("utf-8", errors="replace").strip() or None
    local_ssid = get_wifi_ssid()
    send_msg(conn, (local_ssid or "").encode("utf-8"))

    print(f"Wi-Fi (this device): {format_wifi(local_ssid)}")
    print(f"Wi-Fi (sender):      {format_wifi(sender_ssid)}")
    if local_ssid and sender_ssid and local_ssid != sender_ssid:
        print("  Note: devices report different Wi-Fi networks.")


def receive_file(conn, dest, size, label, rel, base, tid, state):
    """
    Receive `size` bytes plus a SHA-256 digest into dest (via a .part file).
    If a valid .part file exists from an interrupted transfer, resume from it.
    On network disconnect, keep .part and persist progress in session state.
    """
    part = _win_long_path(dest + ".part")
    long_dest = _win_long_path(dest)
    offset = 0
    digest = hashlib.sha256()

    if os.path.isfile(part):
        part_size = os.path.getsize(part)
        if 0 < part_size <= size:
            try:
                digest = hash_file_prefix(part, part_size)
                offset = part_size
            except OSError:
                offset = 0
                digest = hashlib.sha256()
        elif part_size > size:
            os.remove(part)

    # Tell the sender our current offset and prefix hash for verification.
    prefix_hash = digest.digest() if offset else b"\x00" * 32
    conn.sendall(bytes([FILE_NEED]) + struct.pack(">Q", offset) + prefix_hash)

    # Sender confirms whether the prefix matches (b"\x01" = resume, b"\x00" = restart).
    resume_flag = recv_exact(conn, 1)
    if resume_flag == b"\x01" and offset > 0:
        open_mode = "r+b"
        print(f"  Resuming {label} from {human(offset)}/{human(size)}")
    else:
        offset = 0
        digest = hashlib.sha256()
        open_mode = "wb"

    progress = Progress(label, size, initial=offset)
    progress.update(0)

    received = offset
    since_save = 0
    try:
        with open(part, open_mode) as f:
            if open_mode == "r+b":
                f.seek(offset)
                f.truncate(offset)
            remaining = size - offset
            while remaining:
                chunk = conn.recv(min(CHUNK, remaining))
                if not chunk:
                    f.flush()
                    raise ConnectionError("Connection lost during file transfer")
                f.write(chunk)
                digest.update(chunk)
                received += len(chunk)
                remaining -= len(chunk)
                since_save += len(chunk)
                progress.update(len(chunk))
                if since_save >= STATE_SAVE_EVERY:
                    f.flush()
                    state.setdefault("partial", {})[rel] = {
                        "size": size,
                        "offset": received,
                    }
                    save_session(base, tid, state)
                    since_save = 0

        progress.finish()
        expected_digest = recv_exact(conn, 32)
    except (ConnectionError, socket.timeout, TimeoutError, OSError):
        # Preserve .part and record exact bytes written on disk for resume.
        disk_offset = os.path.getsize(part) if os.path.isfile(part) else received
        state.setdefault("partial", {})[rel] = {
            "size": size,
            "offset": disk_offset,
        }
        save_session(base, tid, state)
        print(
            f"\n  [Saved progress] {label}: {human(disk_offset)}/{human(size)} "
            f"(waiting for sender to reconnect)"
        )
        raise

    verified = hmac.compare_digest(digest.digest(), expected_digest)
    if not verified:
        if os.path.exists(part):
            os.remove(part)
        state.get("partial", {}).pop(rel, None)
        save_session(base, tid, state)
        send_status(conn, CHECKSUM_FAILED)
        raise ValueError(f"Checksum mismatch for {os.path.basename(dest)!r}; file discarded")

    os.replace(part, long_dest)
    state.get("partial", {}).pop(rel, None)
    completed = state.setdefault("completed_files", [])
    if rel not in completed:
        completed.append(rel)
    save_session(base, tid, state)
    send_status(conn, OK)


def handle_transfer(conn, addr, base, password, auto_accept, auto_extract=True):
    authenticate(conn, password)
    exchange_wifi_info(conn)

    # Transfer header: deterministic transfer ID, transfer name, total bytes, entry count.
    tid = recv_msg(conn).decode("utf-8")
    validate_transfer_id(tid)
    name = recv_msg(conn).decode("utf-8")
    total, count = struct.unpack(">QI", recv_exact(conn, 12))
    check_component(name)

    state = load_session(base, tid)
    resuming = (
        state is not None
        and state.get("accepted") is True
        and state.get("name") == name
        and state.get("total") == total
        and state.get("count") == count
    )

    if resuming:
        root = state["root"]
        saved_bytes = bytes_already_on_disk(base, state)
        needed = max(0, total - saved_bytes)
        print(
            f"Resuming {name!r} -> {root!r} from {addr[0]} "
            f"({human(saved_bytes)}/{human(total)} already saved)"
        )
        if shutil.disk_usage(base).free < needed:
            send_status(conn, NO_SPACE)
            print("Rejected: not enough free disk space to resume.")
            return
        send_status(conn, OK)
    else:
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
        state = {
            "transfer_id": tid,
            "name": name,
            "root": root,
            "total": total,
            "count": count,
            "accepted": True,
            "completed_files": [],
            "partial": {},
        }
        save_session(base, tid, state)
        send_status(conn, OK)

    remaining = total
    files_done = 0
    seen_entries = set()

    for _ in range(count):
        kind = recv_exact(conn, 1)
        rel = recv_msg(conn).decode("utf-8")
        if rel in seen_entries:
            raise ValueError(f"Duplicate entry in transfer: {rel!r}")
        seen_entries.add(rel)

        parts = rel.split("/")
        if parts[0] != name:
            raise ValueError(f"Entry outside the announced transfer: {rel!r}")
        dest = safe_path(base, [root] + parts[1:])

        if kind == ENTRY_DIR:
            os.makedirs(_win_long_path(dest), exist_ok=True)
            send_status(conn, OK)
        elif kind == ENTRY_FILE:
            (size,) = struct.unpack(">Q", recv_exact(conn, 8))
            if size > remaining:
                raise ValueError("Sender exceeded the announced total size")
            remaining -= size
            files_done += 1
            label = f"[{files_done}] {'/'.join(parts[1:]) or root}"
            long_dest = _win_long_path(dest)

            if (
                rel in state.get("completed_files", [])
                and os.path.isfile(long_dest)
                and os.path.getsize(long_dest) == size
            ):
                conn.sendall(bytes([FILE_DONE]))
                print(f"  {label}: already verified, skipping")
                send_status(conn, OK)
                continue

            if os.path.lexists(long_dest):
                raise ValueError(f"Duplicate entry: {rel!r}")
            os.makedirs(_win_long_path(os.path.dirname(dest)), exist_ok=True)
            receive_file(conn, dest, size, label, rel, base, tid, state)
        else:
            raise ValueError(f"Unknown entry type {kind!r}")

    delete_session(base, tid)
    print(f"Done. Saved {root!r} to {base} (all files verified)")

    if auto_extract and count == 1 and root.lower().endswith(".zip"):
        zip_path = os.path.join(base, root)
        if os.path.isfile(zip_path):
            extract_zip_safely(zip_path, base)


def main():
    parser = argparse.ArgumentParser(description="Receive files over the local network.")
    parser.add_argument("--port", type=int, default=5001, help="Port to listen on (default 5001)")
    parser.add_argument(
        "--host",
        help="Address to bind (default: 0.0.0.0 so listening survives Wi-Fi reconnects)",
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
    parser.add_argument(
        "--no-extract", action="store_true", help="Do not automatically extract received .zip files"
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
    host = args.host or "0.0.0.0"
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    try:
        srv = socket.create_server((host, args.port), family=family)
    except OSError as e:
        parser.exit(1, f"Could not listen on {host}:{args.port}: {e}\n")

    srv.settimeout(1.0)
    last_ssid = get_wifi_ssid()
    last_wifi_check = time.monotonic()

    shown = (lan_ip or "<this machine's IP>") if host in ("0.0.0.0", "::") else host
    print(f"Receiver ready. Listening on {shown}:{args.port}")
    print(f"Wi-Fi network: {format_wifi(last_ssid)}")
    print(f"Files will be saved under: {base}")
    if password:
        print("Password required.")
    print("Waiting for a connection... (Ctrl+C to stop)")

    with srv:
        try:
            while True:
                try:
                    conn, addr = srv.accept()
                except socket.timeout:
                    now = time.monotonic()
                    if now - last_wifi_check >= WIFI_POLL_INTERVAL:
                        last_wifi_check = now
                        cur_ssid = get_wifi_ssid()
                        if cur_ssid != last_ssid:
                            if cur_ssid is None:
                                print(
                                    f"\n[Wi-Fi] Disconnected from '{last_ssid}'. "
                                    "Waiting for Wi-Fi to reconnect..."
                                )
                            else:
                                new_ip = detect_lan_ip() or shown
                                print(
                                    f"\n[Wi-Fi] Connected to '{cur_ssid}' "
                                    f"(IP: {new_ip}:{args.port})"
                                )
                            last_ssid = cur_ssid
                    continue

                print(f"\nConnection from {addr[0]}:{addr[1]}")
                enable_keepalive(conn)
                conn.settimeout(TIMEOUT)
                with conn:
                    try:
                        handle_transfer(
                            conn, addr, base, password, args.yes, auto_extract=not args.no_extract
                        )
                    except (ConnectionError, socket.timeout, TimeoutError, OSError) as e:
                        cur_ssid = get_wifi_ssid()
                        print(f"\n[Disconnect] {e}")
                        print(f"[Wi-Fi] Current network: {format_wifi(cur_ssid)}")
                        print("Partial progress kept on disk. Waiting for sender to resume...")
                        last_ssid = cur_ssid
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