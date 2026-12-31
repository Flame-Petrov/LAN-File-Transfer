"""
End-to-end tests: run the real receiver.py / sender.py over localhost and
speak the protocol by hand to check that malicious input is rejected.

Run with:  python -m unittest discover -s tests -v
"""

import hashlib
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import receiver  # noqa: E402
import sender  # noqa: E402

PY = sys.executable


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def tree(root):
    """Map every relative path under root to 'dir' or its SHA-256."""
    out = {}
    for d, dirs, files in os.walk(root):
        for x in dirs:
            out[os.path.relpath(os.path.join(d, x), root)] = "dir"
        for x in files:
            out[os.path.relpath(os.path.join(d, x), root)] = sha(os.path.join(d, x))
    return out


def start_receiver(port, dest, *extra, stdin_text=None):
    out = tempfile.TemporaryFile(mode="w+", encoding="utf-8", errors="replace")
    proc = subprocess.Popen(
        [PY, "-u", os.path.join(ROOT, "receiver.py"), "--host", "127.0.0.1",
         "--port", str(port), "--dest", dest, *extra],
        stdin=subprocess.PIPE, stdout=out, stderr=subprocess.STDOUT,
        text=True, encoding="utf-8", errors="replace",
    )
    proc._out_file = out
    if stdin_text:
        proc.stdin.write(stdin_text)
        proc.stdin.flush()
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            return proc
        except OSError:
            time.sleep(0.1)
    proc.kill()
    proc.communicate()
    out.seek(0)
    output = out.read()
    out.close()
    raise RuntimeError("receiver did not start:\n" + output)


def stop_receiver(proc):
    proc.terminate()
    try:
        proc.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
    finally:
        out = getattr(proc, "_out_file", None)
        if out is not None:
            out.close()


def run_sender(port, path):
    return subprocess.run(
        [PY, os.path.join(ROOT, "sender.py")], input=f"127.0.0.1:{port}\n{path}\n",
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60,
    )


def raw_client(port, name, entries, total, digest_override=None):
    """
    Speak the LFT3 protocol by hand. entries = [(kind, rel_path, data_or_None)].
    Returns the status bytes received (handshake, accept, then one per entry).
    """
    seen = []
    tid = hashlib.sha256(
        f"{name}:{total}:{len(entries)}:{time.monotonic_ns()}".encode("utf-8")
    ).hexdigest()[:32]
    with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
        try:
            s.sendall(receiver.MAGIC)
            assert sender.recv_exact(s, 1) == b"\0"
            seen.append(sender.recv_exact(s, 1)[0])
            # Wi-Fi SSID exchange
            sender.send_msg(s, b"")
            sender.recv_msg(s)
            # Transfer header
            sender.send_msg(s, tid.encode("utf-8"))
            sender.send_msg(s, name.encode("utf-8"))
            s.sendall(struct.pack(">QI", total, len(entries)))
            seen.append(sender.recv_exact(s, 1)[0])
            if seen[-1] != receiver.OK:
                return seen
            for kind, rel, data in entries:
                s.sendall(kind)
                sender.send_msg(s, rel.encode("utf-8"))
                if kind == receiver.ENTRY_FILE:
                    s.sendall(struct.pack(">Q", len(data)))
                    file_status = sender.recv_exact(s, 1)[0]
                    if file_status != receiver.FILE_NEED:
                        seen.append(file_status)
                        break
                    sender.recv_exact(s, 40)  # 8-byte offset + 32-byte prefix hash
                    s.sendall(b"\x00")  # start from offset 0
                    s.sendall(data)
                    s.sendall(digest_override or hashlib.sha256(data).digest())
                seen.append(sender.recv_exact(s, 1)[0])
        except (OSError, IndexError):
            pass  # the receiver may reset the connection after rejecting
    return seen


class TransferTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.work = tempfile.mkdtemp()
        cls.src = os.path.join(cls.work, "proj")
        os.makedirs(os.path.join(cls.src, "a", "b"))
        os.makedirs(os.path.join(cls.src, "empty"))
        open(os.path.join(cls.src, "zero.bin"), "wb").close()
        with open(os.path.join(cls.src, "a", "b", "big.bin"), "wb") as f:
            f.write(os.urandom(3 * 1024 * 1024 + 7))
        with open(os.path.join(cls.src, "a", "ünï.txt"), "w", encoding="utf-8") as f:
            f.write("hello")
        cls.single = os.path.join(cls.work, "single.dat")
        with open(cls.single, "wb") as f:
            f.write(os.urandom(5000))

        cls.dest = os.path.join(cls.work, "recv")
        os.makedirs(cls.dest)
        cls.port = free_port()
        cls.proc = start_receiver(cls.port, cls.dest, "--yes")

    @classmethod
    def tearDownClass(cls):
        stop_receiver(cls.proc)
        shutil.rmtree(cls.work, ignore_errors=True)

    def assertRejected(self, seen):
        # Handshake + accept may succeed, but the entry itself must never get OK.
        self.assertTrue(len(seen) <= 2 or seen[-1] != receiver.OK, seen)

    def test_directory_roundtrip(self):
        r = run_sender(self.port, self.src)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertEqual(tree(os.path.join(self.dest, "proj")), tree(self.src))

    def test_existing_name_is_not_overwritten(self):
        for _ in range(2):
            self.assertEqual(run_sender(self.port, self.single).returncode, 0)
        names = sorted(n for n in os.listdir(self.dest) if n.startswith("single"))
        self.assertEqual(names, ["single (1).dat", "single.dat"])
        for n in names:
            self.assertEqual(sha(os.path.join(self.dest, n)), sha(self.single))

    def test_quoted_path(self):
        r = run_sender(self.port, f'"{self.src}"')
        self.assertEqual(r.returncode, 0, r.stdout)

    def test_path_traversal_rejected(self):
        evil = ["x/../../evil.txt", "x/C:/evil.txt", "x/sub\\..\\..\\evil.txt", "x/a:stream", "x//evil.txt"]
        if os.name == "nt":
            evil.append("x/NUL")
        for rel in evil:
            with self.subTest(rel=rel):
                self.assertRejected(raw_client(self.port, "x", [(b"F", rel, b"pwned")], 5))
        for name in ["..", "C:", "a/b", ""]:
            with self.subTest(name=name):
                seen = raw_client(self.port, name, [], 0)
                self.assertNotIn(receiver.OK, seen[1:])
        self.assertFalse(any("evil" in f for _, _, fs in os.walk(self.work) for f in fs))

    def test_entry_outside_announced_root_rejected(self):
        self.assertRejected(raw_client(self.port, "y", [(b"F", "z/file", b"data")], 4))
        self.assertFalse(os.path.exists(os.path.join(self.dest, "z")))

    def test_size_over_announced_total_rejected(self):
        self.assertRejected(raw_client(self.port, "big", [(b"F", "big", b"x" * 100)], 10))
        self.assertFalse(os.path.exists(os.path.join(self.dest, "big")))

    def test_corrupted_file_discarded(self):
        seen = raw_client(self.port, "corrupt.bin", [(b"F", "corrupt.bin", b"abc")], 3,
                          digest_override=b"\0" * 32)
        self.assertEqual(seen[-1], receiver.CHECKSUM_FAILED)
        self.assertFalse(any(n.startswith("corrupt") for n in os.listdir(self.dest)))

    def test_survives_incompatible_client(self):
        with socket.create_connection(("127.0.0.1", self.port)) as s:
            sender.send_msg(s, b"old-protocol.txt")
            time.sleep(0.3)
        self.assertEqual(run_sender(self.port, self.single).returncode, 0)

    def test_zip_auto_extracted_with_utf8_names(self):
        zip_src = os.path.join(self.work, "archive.zip")
        nested = "Измервания в информационните технологии/Лаб 4/Доклад с дълго име.txt"
        with zipfile.ZipFile(zip_src, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(nested, "съдържание".encode("utf-8"))
        r = run_sender(self.port, zip_src)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertTrue(os.path.isfile(os.path.join(self.dest, "archive.zip")))
        extracted = os.path.join(self.dest, "archive", *nested.split("/"))
        self.assertTrue(os.path.isfile(extracted))
        with open(extracted, "r", encoding="utf-8") as f:
            self.assertEqual(f.read(), "съдържание")

    def test_zip_slip_not_extracted(self):
        for label, bad_entry in [("slash", "../../escaped.txt"), ("backslash", "..\\..\\escaped.txt")]:
            with self.subTest(label=label):
                zip_src = os.path.join(self.work, f"evil_slip_{label}.zip")
                with zipfile.ZipFile(zip_src, "w") as zf:
                    zf.writestr(zipfile.ZipInfo(bad_entry), b"pwned")
                r = run_sender(self.port, zip_src)
                self.assertEqual(r.returncode, 0, r.stdout)
                self.assertFalse(os.path.exists(os.path.join(self.dest, f"evil_slip_{label}")))
        self.assertFalse(any("escaped.txt" in fs for _, _, fs in os.walk(self.work)))

    def test_zip_with_backslash_separators_extracted(self):
        zip_src = os.path.join(self.work, "win_sep.zip")
        with zipfile.ZipFile(zip_src, "w") as zf:
            zf.writestr(zipfile.ZipInfo("dir\\sub\\note.txt"), b"ok-backslash")
        r = run_sender(self.port, zip_src)
        self.assertEqual(r.returncode, 0, r.stdout)
        extracted = os.path.join(self.dest, "win_sep", "dir", "sub", "note.txt")
        self.assertTrue(os.path.isfile(extracted))
        with open(extracted, "rb") as f:
            self.assertEqual(f.read(), b"ok-backslash")

    def test_docx_not_auto_extracted(self):
        docx_src = os.path.join(self.work, "doc.docx")
        with zipfile.ZipFile(docx_src, "w") as zf:
            zf.writestr("[Content_Types].xml", b"<Types/>")
        r = run_sender(self.port, docx_src)
        self.assertEqual(r.returncode, 0, r.stdout)
        dst = os.path.join(self.dest, "doc.docx")
        self.assertTrue(zipfile.is_zipfile(dst))
        self.assertFalse(os.path.exists(os.path.join(self.dest, "doc")))


class PromptTests(unittest.TestCase):
    def test_declined_transfer(self):
        work = tempfile.mkdtemp()
        try:
            src = os.path.join(work, "f.txt")
            with open(src, "w") as f:
                f.write("x")
            port = free_port()
            proc = start_receiver(port, os.path.join(work, "recv"), stdin_text="n\n")
            r = run_sender(port, src)
            stop_receiver(proc)
            self.assertEqual(r.returncode, 1)
            self.assertIn("declined", r.stdout)
            self.assertEqual(os.listdir(os.path.join(work, "recv")), [])
        finally:
            shutil.rmtree(work, ignore_errors=True)

    def test_no_extract_flag_skips_zip_extraction(self):
        work = tempfile.mkdtemp()
        try:
            zip_src = os.path.join(work, "bundle.zip")
            with zipfile.ZipFile(zip_src, "w") as zf:
                zf.writestr("hello.txt", b"world")
            recv_dir = os.path.join(work, "recv")
            port = free_port()
            proc = start_receiver(port, recv_dir, "--yes", "--no-extract")
            r = run_sender(port, zip_src)
            stop_receiver(proc)
            self.assertEqual(r.returncode, 0, r.stdout)
            self.assertEqual(os.listdir(recv_dir), ["bundle.zip"])
        finally:
            shutil.rmtree(work, ignore_errors=True)


class UnitTests(unittest.TestCase):
    def test_password_challenge(self):
        original = sender.getpass.getpass
        try:
            for given, ok in [("secret", True), ("wrong", False)]:
                with self.subTest(given=given):
                    a, b = socket.socketpair()
                    errors = []

                    def serve():
                        try:
                            receiver.authenticate(a, "secret")
                        except Exception as e:
                            errors.append(e)

                    t = threading.Thread(target=serve)
                    t.start()
                    sender.getpass.getpass = lambda prompt="": given
                    try:
                        sender.authenticate(b)
                        client_ok = True
                    except sender.TransferError:
                        client_ok = False
                    t.join()
                    a.close()
                    b.close()
                    self.assertEqual(client_ok, ok)
                    self.assertEqual(not errors, ok)
        finally:
            sender.getpass.getpass = original

    def test_parse_ip_port(self):
        self.assertEqual(sender.parse_ip_port("192.168.1.2:5001"), ("192.168.1.2", 5001))
        self.assertEqual(sender.parse_ip_port(" [fe80::1]:5001 "), ("fe80::1", 5001))
        for bad in ["fe80::1:5001", "1.2.3.4", "1.2.3.4:99999", ":5001", "1.2.3.4:abc"]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                sender.parse_ip_port(bad)

    def test_unique_name(self):
        work = tempfile.mkdtemp()
        try:
            self.assertEqual(receiver.unique_name(work, "a.txt"), "a.txt")
            open(os.path.join(work, "a.txt"), "w").close()
            open(os.path.join(work, "a (1).txt.part"), "w").close()
            self.assertEqual(receiver.unique_name(work, "a.txt"), "a (2).txt")
        finally:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
