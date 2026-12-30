#!/usr/bin/env python3
"""
Cross-platform Wi-Fi SSID detection and socket keepalive helpers.
"""

import os
import platform
import re
import socket
import subprocess


def get_wifi_ssid():
    """Return the currently connected Wi-Fi SSID, or None if not on Wi-Fi."""
    system = platform.system()
    try:
        if system == "Windows":
            out = subprocess.check_output(
                ["netsh", "wlan", "show", "interfaces"],
                text=True,
                encoding="utf-8",
                errors="ignore",
                stderr=subprocess.DEVNULL,
            )
            for line in out.splitlines():
                match = re.match(r"^\s*SSID\s*:\s*(.+?)\s*$", line)
                if match:
                    ssid = match.group(1).strip()
                    return ssid or None

        elif system == "Linux":
            # Fast path via iwgetid if installed
            try:
                ssid = subprocess.check_output(
                    ["iwgetid", "-r"],
                    text=True,
                    stderr=subprocess.DEVNULL,
                ).strip()
                if ssid:
                    return ssid
            except (subprocess.SubprocessError, FileNotFoundError):
                pass

            # Fallback to NetworkManager (force English output with LC_ALL=C)
            env = {**os.environ, "LC_ALL": "C"}
            out = subprocess.check_output(
                ["nmcli", "-t", "-f", "ACTIVE,SSID", "dev", "wifi"],
                text=True,
                stderr=subprocess.DEVNULL,
                env=env,
            )
            for line in out.splitlines():
                if line.startswith("yes:"):
                    ssid = line.split(":", 1)[1].strip()
                    return ssid or None

        elif system == "Darwin":
            device = _macos_wifi_device() or "en0"
            out = subprocess.check_output(
                ["networksetup", "-getairportnetwork", device],
                text=True,
                stderr=subprocess.DEVNULL,
            )
            if "Current Wi-Fi Network:" in out:
                ssid = out.split("Current Wi-Fi Network:", 1)[1].strip()
                return ssid or None
    except (subprocess.SubprocessError, FileNotFoundError, OSError):
        return None
    return None


def _macos_wifi_device():
    try:
        out = subprocess.check_output(
            ["networksetup", "-listallhardwareports"],
            text=True,
            stderr=subprocess.DEVNULL,
        )
        lines = out.splitlines()
        for i, line in enumerate(lines):
            if "Wi-Fi" in line or "AirPort" in line:
                for next_line in lines[i + 1 : i + 4]:
                    if next_line.strip().startswith("Device:"):
                        return next_line.split(":", 1)[1].strip()
    except (subprocess.SubprocessError, FileNotFoundError, OSError):
        return None
    return None


def format_wifi(ssid):
    """Human-readable label for a Wi-Fi SSID."""
    return ssid if ssid else "Not connected (Ethernet / Unknown)"


def detect_lan_ip():
    """Best guess at this machine's LAN IPv4 address (no packets are sent)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except OSError:
        return None


def enable_keepalive(sock, idle=5, interval=3, count=3):
    """Enable TCP keepalive so dropped Wi-Fi links are detected quickly."""
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    except OSError:
        return

    system = platform.system()
    try:
        if system == "Linux":
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, idle)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, interval)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, count)
        elif system == "Darwin":
            TCP_KEEPALIVE = 0x10
            sock.setsockopt(socket.IPPROTO_TCP, TCP_KEEPALIVE, idle)
        elif system == "Windows" and hasattr(socket, "SIO_KEEPALIVE_VALS"):
            sock.ioctl(socket.SIO_KEEPALIVE_VALS, (1, idle * 1000, interval * 1000))
    except OSError:
        pass