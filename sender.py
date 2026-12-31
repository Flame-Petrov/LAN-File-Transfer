#!/usr/bin/env python3
"""
Sender: sends a file or an entire directory to a receiver on the same network.

Supports Wi-Fi network reporting, automatic retry on disconnect, and resume.

Run interactively or pass flags:
    python sender.py [--to 192.168.1.25:5001] [--path /path/to/file] [--retries 10]
"""

import argparse
import getpass
import hashlib
import hmac
import os
import socket
import struct
import sys
import time

from wifi_utils import enable_keepalive, format_wifi, get_wifi_ssid

CHUNK = 1024 * 1024  # 1 MB
MAGIC = b"LFT3"  # protocol identifier + version (Wi-Fi + resume)
TIMEOUT = 15  # seconds of silence before a transfer is considered dropped

# Status codes sent back by the receiver (must match receiver.py).
OK, REJECTED, AUTH_FAILED, CHECKSUM_FAILED, NO_SPACE, ERROR = range(6)
STATUS_TEXT = {
    REJECTED: "the receiver declined the transfer",
    AUTH_FAILED: "wrong password",
    CHECKSUM_FAILED: "checksum mismatch (data was corrupted in transit)",
    NO_SPACE: "not enough free disk space on the receiver",
    ERROR: "the receiver reported an error (see its console)",
}

# Per-file resume negotiation codes (must match receiver.py).
FILE_NEED, FILE_DONE = 10, 11

ENTRY_FILE, ENTRY_DIR = b"F", b"D"


class TransferError(Exception):
    def __init__(self, message, code=None):
        super().__init__(message)
        self.code = code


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


def recv_msg(conn):
    """Read a length-prefixed message (4-byte big-endian length + payload)."""
    (length,) = struct.unpack(">I", recv_exact(conn, 4))
    return recv_exact(conn, length)


def expect_ok(conn):
    code = recv_exact(conn, 1)[0]
    if code != OK:
        raise TransferError(STATUS_TEXT.get(code, f"unknown status {code}"), code=code)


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


def compute_transfer_id(name, entries):
    """Deterministic 32-char hex ID for this transfer manifest (enables resume)."""
    h = hashlib.sha256()
    h.update(name.encode("utf-8") + b"\0")
    for kind, _, rel, size in entries:
        h.update(kind + rel.encode("utf-8") + struct.pack(">Q", size) + b"\0")
    return h.hexdigest()[:32]


def send_file_data(conn, abs_path, rel_path, size, offset, receiver_prefix_hash, tracker):
    """
    Send remaining bytes of the file (resuming from `offset` if the prefix hash
    matches), then send the full-file SHA-256 digest.
    """
    digest = hashlib.sha256()
    with open(abs_path, "rb") as f:
        resume_ok = False
        if 0 < offset <= size:
            read_so_far = 0
            while read_so_far < offset:
                chunk = f.read(min(CHUNK, offset - read_so_far))
                if not chunk:
                    raise TransferError(f"{rel_path} shrank while being sent")
                digest.update(chunk)
                read_so_far += len(chunk)
            if hmac.compare_digest(digest.digest(), receiver_prefix_hash):
                resume_ok = True

        if resume_ok:
            conn.sendall(b"\x01")
            print(f"  Resuming {rel_path} from {human(offset)}/{human(size)}")
            start_offset = offset
        else:
            conn.sendall(b"\x00")
            f.seek(0)
            digest = hashlib.sha256()
            start_offset = 0

        progress = Progress(rel_path, size, initial=start_offset)
        progress.update(0)

        remaining = size - start_offset
        while remaining:
            chunk = f.read(min(CHUNK, remaining))
            if not chunk:
                raise TransferError(f"{rel_path} shrank while being sent")
            conn.sendall(chunk)
            digest.update(chunk)
            remaining -= len(chunk)
            tracker["bytes_this_attempt"] += len(chunk)
            tracker["last_file"] = rel_path
            tracker["last_file_done"] = size - remaining
            tracker["last_file_total"] = size
            progress.update(len(chunk))

        grew = f.read(1)

    progress.finish()
    if grew:
        raise TransferError(f"{rel_path} grew while being sent")
    conn.sendall(digest.digest())


def authenticate(conn, password_cache=None):
    """Send the protocol header and answer the password challenge if required."""
    conn.sendall(MAGIC)
    if recv_exact(conn, 1) == b"\1":
        nonce = recv_exact(conn, 32)
        if password_cache is None:
            password = getpass.getpass("The receiver requires a password: ")
        else:
            if password_cache[0] is None:
                password_cache[0] = getpass.getpass("The receiver requires a password: ")
            password = password_cache[0]
        conn.sendall(
            hmac.new(password.encode("utf-8"), nonce, hashlib.sha256).digest()
        )
    expect_ok(conn)


def exchange_wifi_info(conn):
    """Exchange Wi-Fi SSID names with the receiver and display them."""
    local_ssid = get_wifi_ssid()
    send_msg(conn, (local_ssid or "").encode("utf-8"))
    receiver_ssid = recv_msg(conn).decode("utf-8", errors="replace").strip() or None

    print(f"Wi-Fi (this device): {format_wifi(local_ssid)}")
    print(f"Wi-Fi (receiver):    {format_wifi(receiver_ssid)}")
    if local_ssid and receiver_ssid and local_ssid != receiver_ssid:
        print("  Note: devices report different Wi-Fi networks.")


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


def send_all(conn, tid, name, entries, total, password_cache, tracker):
    authenticate(conn, password_cache)
    exchange_wifi_info(conn)

    send_msg(conn, tid.encode("utf-8"))
    send_msg(conn, name.encode("utf-8"))
    conn.sendall(struct.pack(">QI", total, len(entries)))

    print("Waiting for the receiver to accept (or resume)...")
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
            print(f"[{i}/{n_files}] {rel}")
            conn.sendall(struct.pack(">Q", size))
            file_status = recv_exact(conn, 1)[0]
            if file_status == FILE_DONE:
                print(f"  Already transferred and verified on receiver, skipping.")
                expect_ok(conn)
                continue
            if file_status != FILE_NEED:
                raise TransferError(
                    STATUS_TEXT.get(file_status, f"unknown status {file_status}"),
                    code=file_status,
                )
            (offset,) = struct.unpack(">Q", recv_exact(conn, 8))
            prefix_hash = recv_exact(conn, 32)
            send_file_data(conn, ap, rel, size, offset, prefix_hash, tracker)
        expect_ok(conn)


def wait_for_wifi_or_delay(delay, started_on_wifi):
    """
    Wait up to `delay` seconds before retrying. If the transfer started on Wi-Fi
    and Wi-Fi is currently disconnected, poll every second and resume early as
    soon as Wi-Fi comes back (after a brief settle delay).
    """
    deadline = time.monotonic() + delay
    was_offline = False

    while True:
        ssid = get_wifi_ssid()
        if started_on_wifi and ssid is None:
            if not was_offline:
                print("[Wi-Fi] Network disconnected. Waiting for Wi-Fi to reconnect...")
                was_offline = True
            if time.monotonic() >= deadline:
                return None
            time.sleep(1.0)
        else:
            if was_offline and ssid:
                print(f"[Wi-Fi] Reconnected to '{ssid}'. Resuming transfer...")
                time.sleep(1.0)  # let routing/DHCP settle
                return ssid
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return ssid
            time.sleep(min(1.0, remaining))


def send_with_retry(
    ip,
    port,
    tid,
    name,
    entries,
    total,
    max_retries=10,
    base_delay=2.0,
    max_delay=30.0,
):
    initial_ssid = get_wifi_ssid()
    started_on_wifi = initial_ssid is not None
    password_cache = [None]
    attempt = 0

    while True:
        tracker = {
            "bytes_this_attempt": 0,
            "last_file": None,
            "last_file_done": 0,
            "last_file_total": 0,
        }

        if attempt > 0:
            delay = min(base_delay * (2 ** (attempt - 1)), max_delay)
            cur_ssid = get_wifi_ssid()
            print(
                f"[Retry {attempt}/{max_retries}] Waiting {delay:.0f}s before reconnecting "
                f"(Wi-Fi: {format_wifi(cur_ssid)})..."
            )
            cur_ssid = wait_for_wifi_or_delay(delay, started_on_wifi)
            if started_on_wifi and cur_ssid is None:
                attempt += 1
                if attempt > max_retries:
                    raise TransferError(
                        f"Wi-Fi stayed disconnected after {max_retries} retry attempts."
                    )
                continue

        print(f"Connecting to {ip}:{port}...")
        try:
            conn = socket.create_connection((ip, port), timeout=10)
        except OSError as e:
            attempt += 1
            if attempt > max_retries:
                raise TransferError(
                    f"Could not connect after {max_retries} attempts: {e}"
                ) from e
            print(f"[Disconnect] Could not connect: {e}")
            continue

        with conn:
            enable_keepalive(conn)
            conn.settimeout(TIMEOUT)
            try:
                send_all(conn, tid, name, entries, total, password_cache, tracker)
                return
            except TransferError as e:
                # Checksum errors can be recovered by retrying; auth/reject/disk errors cannot.
                if e.code != CHECKSUM_FAILED:
                    raise
                print(f"\n[Warning] {e}. Will retry file...")
                attempt += 1
                if attempt > max_retries:
                    raise TransferError(
                        f"Transfer failed after {max_retries} retries: {e}", code=e.code
                    ) from e
            except (ConnectionError, socket.timeout, TimeoutError, OSError) as e:
                print(f"\n[Disconnect] Connection interrupted: {e}")
                if tracker["last_file"]:
                    print(
                        f"  Last sent position: {tracker['last_file']} "
                        f"({human(tracker['last_file_done'])}/{human(tracker['last_file_total'])})"
                    )
                # Reset consecutive failure counter if real data was transferred.
                if tracker["bytes_this_attempt"] > 0:
                    attempt = 1
                else:
                    attempt += 1
                if attempt > max_retries:
                    raise TransferError(
                        f"Transfer failed after {max_retries} reconnect attempts: {e}"
                    ) from e


def main():
    parser = argparse.ArgumentParser(
        description="Send a file or directory over the local network with Wi-Fi retry & resume."
    )
    parser.add_argument("--to", help="Receiver address as ip:port (or [ipv6]:port)")
    parser.add_argument("--path", help="Path to the file or directory to send")
    parser.add_argument(
        "--retries", type=int, default=10, help="Max consecutive reconnect attempts (default 10)"
    )
    parser.add_argument(
        "--retry-delay", type=float, default=2.0, help="Initial retry delay in seconds (default 2)"
    )
    parser.add_argument(
        "--max-delay", type=float, default=30.0, help="Max retry delay in seconds (default 30)"
    )
    args = parser.parse_args()

    print(f"Wi-Fi network: {format_wifi(get_wifi_ssid())}")

    if args.to:
        try:
            ip, port = parse_ip_port(args.to)
        except ValueError as e:
            parser.error(str(e))
    else:
        while True:
            try:
                ip, port = parse_ip_port(input("Type the ip and the port of the receiver => "))
                break
            except ValueError as e:
                print(f"  {e}")

    # Strip quotes that Windows adds when a path is dragged into the terminal.
    path = (args.path or input("Path to the file or directory to send => ")).strip().strip('"')

    try:
        name, entries = gather_entries(path)
    except (OSError, ValueError) as e:
        print(e)
        sys.exit(1)

    total = sum(size for _, _, _, size in entries)
    tid = compute_transfer_id(name, entries)

    try:
        send_with_retry(
            ip,
            port,
            tid,
            name,
            entries,
            total,
            max_retries=args.retries,
            base_delay=args.retry_delay,
            max_delay=args.max_delay,
        )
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