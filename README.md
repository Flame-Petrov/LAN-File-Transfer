# 📡 LAN File Transfer

Send large files and directories between computers on the same Wi-Fi network using two simple Python scripts — no dependencies required.

---

## 📋 Requirements

- Python 3.6+
- Both machines connected to the **same Wi-Fi network**
- No third-party libraries needed (standard library only)

---

## 🗂 Files

| File | Role |
|------|------|
| `receiver.py` | Run on the machine that **receives** the file |
| `sender.py` | Run on the machine that **sends** the file |

---

## 🚀 Usage

### 1. Start the Receiver

Run this first on the destination machine. It will print the local IP address to use on the sender side.

```bash
python receiver.py
```

**Output example:**
```
Receiver ready. Listening on 192.168.1.25:5001
Files will be saved under: /home/user/
Waiting for a connection... (Ctrl+C to stop)
```

> Files and directories are saved in the **same folder as `receiver.py`**.

You can optionally change the port:
```bash
python receiver.py --port 6000
```

---

### 2. Run the Sender

Run this on the source machine. You will be prompted for the receiver's IP and port, then the path to send.

```bash
python sender.py
```

**Prompts:**
```
Type the ip and the port of the receiver => 192.168.1.25:5001
Path to the file or directory to send => /home/user/videos/movie.mkv
```

Both single files and entire directories are supported.

---

## 📊 Transfer Progress

Progress is shown on the sender side in real time:

```
==> Transferring 'movie.mkv' (1 file(s), 4.2GB) ...
[1/1]
  Transferring movie.mkv: 1.0GB/4.2GB ( 23.8%)
```

The receiver also prints per-file progress as data arrives.

---

## 💡 Examples

**Send a single file:**
```
=> 192.168.1.25:5001
=> /home/user/archive.zip
```

**Send an entire folder:**
```
=> 192.168.1.25:5001
=> /home/user/project_folder
```
The folder structure is preserved on the receiver side.

---

## 🔒 Notes

- Make sure **port 5001** (or your chosen port) is not blocked by a firewall.
- Path traversal attacks are blocked — files are always saved inside the receiver's directory.
- The receiver stays running after a transfer and waits for the next connection.

---

## 🛑 Stop the Receiver

Press `Ctrl+C` in the receiver terminal at any time.
