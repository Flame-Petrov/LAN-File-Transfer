<div align="center">

# 📡 LAN File Transfer

**Send files and whole folders between computers on the same network — two Python scripts, zero dependencies.**

[![tests](https://github.com/Flame-Petrov/LAN-File-Transfer/actions/workflows/tests.yml/badge.svg)](https://github.com/Flame-Petrov/LAN-File-Transfer/actions/workflows/tests.yml)
![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-3776AB?logo=python&logoColor=white)
![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen)
![Platforms](https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey)

<img src="docs/screenshots/transfer.png" alt="Receiver and sender terminals transferring a folder of photos" width="100%">

</div>

---

## ✨ Features

- **Files or entire folders** — folder structure is preserved, including empty folders
- **Verified transfers** — every file is checked with SHA-256; corrupted data is discarded
- **No partial files** — data is written to `name.part` and only renamed once complete
- **Never overwrites** — an existing name is saved as `name (1)`, `name (2)`, …
- **You stay in control** — every transfer must be accepted on the receiver, optionally behind a password
- **Hardened against malicious senders** — path traversal, absolute paths and drive letters are rejected
- **Large-file friendly** — streamed in 1 MB chunks with live progress on both sides
- **IPv4 and IPv6**, Windows, macOS and Linux, Python standard library only

## 🚀 Quick start

Each script is self-contained — copy `receiver.py` to the destination machine and `sender.py` to the source machine.

**1. On the receiving machine**

```bash
python receiver.py
```

```
Receiver ready. Listening on 192.168.1.25:5001
Files will be saved under: /home/you/LAN-File-Transfer/received
Waiting for a connection... (Ctrl+C to stop)
```

**2. On the sending machine**

```bash
python sender.py
```

```
Type the ip and the port of the receiver => 192.168.1.25:5001
Path to the file or directory to send => /home/you/Pictures/vacation-photos
```

**3. Back on the receiver**, check the name, size and sender's IP, then type `y` to accept.

> [!TIP]
> On Windows you can drag a file or folder into the terminal at the path prompt — surrounding quotes are removed automatically.
> IPv6 addresses go in brackets: `[fe80::1]:5001`.

## ⚙️ Receiver options

| Option | Default | Description |
|--------|---------|-------------|
| `--port PORT` | `5001` | Port to listen on |
| `--host ADDR` | this machine's LAN IP | Address to listen on — `0.0.0.0` listens on every interface |
| `--dest DIR` | `received/` next to the script | Folder to save into |
| `--password` | off | Prompt for a password that senders must enter |
| `--yes` | off | Accept transfers without asking — use together with `--password` |

The sender has no options: it asks for everything it needs, including the password when the receiver requires one.

## 🔐 Password protection

Start the receiver with `--password` and only senders who know it can connect. It uses a challenge–response (HMAC-SHA256), so the password itself never travels over the network.

<img src="docs/screenshots/password.png" alt="A sender is refused with a wrong password, then succeeds with the right one" width="100%">

## 🛡️ Protection against malicious senders

The receiver validates every path before touching the disk, so a sender can't write outside the destination folder or slip in corrupted data:

<p align="center">
  <img src="docs/screenshots/protection.png" alt="The receiver rejecting path traversal, an absolute Windows path and a file with a bad checksum" width="60%">
</p>

What gets rejected:

- `..` path components, absolute paths, drive letters (`C:`) and backslash tricks
- Windows device names (`CON`, `NUL`, `COM1`, …) and alternate data streams (`file:stream`)
- Entries outside the folder that was announced, or more data than was announced
- Files whose SHA-256 doesn't match — the partial file is deleted
- Transfers larger than the free disk space

## 🔧 How it works

A single TCP connection carries the whole transfer:

```
sender                                   receiver
  │── "LFT2" (protocol + version) ──────────▶│
  │◀──────── password challenge (optional) ──│
  │── HMAC-SHA256(password, challenge) ─────▶│
  │── name, total size, entry count ────────▶│  ← shown in the "Accept?" prompt
  │◀───────────────────────────── accepted ──│
  │── for each folder: path ────────────────▶│
  │── for each file: path, size, data,       │
  │                  SHA-256 ───────────────▶│  ← written to .part, verified, renamed
  │◀────────────────────────── OK / error ───│
```

Every reply is a one-byte status code, so the sender always knows whether each file landed intact.

## ⚠️ Limitations

- **Not encrypted.** File contents travel in plain text. Use it on networks you trust, not on public Wi-Fi for sensitive data.
- **One transfer at a time.** Further senders wait until the current transfer finishes.
- **VPNs.** With a VPN active, the auto-detected address may be the VPN's — pass `--host` with your LAN IP.
- **Firewall.** Allow incoming connections on port `5001` (or your chosen port) on the receiver.
- Symbolic links and special files are skipped (the sender lists them).
- A transfer is aborted if the other side is silent for 60 seconds.

## 🧪 Running the tests

The test suite runs real transfers over localhost and attacks the receiver with malicious input.

```bash
python -m unittest discover -s tests -v
```

Tests run automatically on Windows, macOS and Linux for every push.

## 📁 Project structure

```
├── receiver.py              # run on the machine that receives
├── sender.py                # run on the machine that sends
├── tests/
│   └── test_transfer.py     # end-to-end and security tests
├── docs/screenshots/        # images used in this README
└── .github/workflows/       # CI: tests on Windows, macOS, Linux
```
