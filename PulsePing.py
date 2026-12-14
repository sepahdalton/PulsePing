import argparse
import ctypes
import os
import platform
import random
import re
import socket
import statistics
import struct
import subprocess
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from urllib.error import URLError
from urllib.request import Request, urlopen


POPULAR_DNS_RESOLVERS: list[str] = [
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "149.112.112.112",
    "208.67.222.222",
    "208.67.220.220",
]

POPULAR_IPS_LIST: list[str] = [
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "208.67.222.222",
    "4.2.2.1",
    "4.2.2.4",
]

COMMON_TCP_PORTS: list[tuple[str, str]] = [
    ("53", "DNS"),
    ("80", "HTTP"),
    ("443", "HTTPS / TLS"),
    ("853", "DNS over TLS"),
    ("3074", "Gaming / P2P"),
    ("3659", "EA Multiplayer"),
    ("27015", "Game Server"),
]

DEFAULT_MULTI_PORTS_TEXT = ", ".join(p for p, _ in COMMON_TCP_PORTS)

EA_GAME_DOMAINS: list[str] = [
    "ea.com",
    "easports.com",
    "futbin.com",
    "origin.com",
]

PUBLIC_IP_ENDPOINTS: list[str] = [
    "https://api.ipify.org",
    "https://ipv4.icanhazip.com",
    "https://ifconfig.me/ip",
]

IPV4_RE = re.compile(r"^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$")


def get_public_ip(timeout_sec: float = 3.0) -> str | None:
    """Fetch the real outbound public IP address of the internet connection."""
    for url in PUBLIC_IP_ENDPOINTS:
        try:
            req = Request(url, headers={"User-Agent": "PulsePing/1.3"})
            with urlopen(req, timeout=timeout_sec) as resp:
                raw = resp.read().decode("utf-8", errors="ignore").strip()
                first_line = raw.splitlines()[0].strip() if raw else ""
                if IPV4_RE.match(first_line):
                    return first_line
        except (URLError, TimeoutError, OSError, ValueError):
            continue
    return None


def is_admin() -> bool:
    """Check whether the current process has Administrator (Windows) or root (POSIX) privileges."""
    system = platform.system().lower()
    if system == "windows":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


def relaunch_as_admin_windows(extra_args: list[str]) -> tuple[bool, str]:
    """Relaunch the current script/executable elevated on Windows via ShellExecuteW ('runas')."""
    if platform.system().lower() != "windows":
        return False, "Automatic ShellExecuteW elevation is only available on Windows."

    executable = sys.executable
    if getattr(sys, "frozen", False):
        cmd_args = extra_args
    else:
        script_path = os.path.abspath(sys.argv[0])
        cmd_args = [script_path, *extra_args]

    params = subprocess.list2cmdline(cmd_args)
    try:
        ret = ctypes.windll.shell32.ShellExecuteW(
            None,
            "runas",
            executable,
            params,
            None,
            1,
        )
        if int(ret) > 32:
            return True, "Relaunched as Administrator to apply DNS settings."
        return False, f"UAC elevation was cancelled or failed (ShellExecuteW code {ret})."
    except Exception as exc:
        return False, f"Failed to relaunch as Administrator: {exc}"


def _get_windows_active_interfaces() -> list[str]:
    """Return connected/up Windows network interface names via netsh."""
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    names: list[str] = []
    try:
        proc = subprocess.run(
            ["netsh", "interface", "show", "interface"],
            capture_output=True,
            text=True,
            timeout=8,
            creationflags=flags,
        )
        for line in proc.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[0].lower() == "enabled" and parts[1].lower() == "connected":
                iface_name = " ".join(parts[3:]).strip()
                if iface_name and iface_name not in names:
                    names.append(iface_name)
    except Exception:
        pass
    return names


def apply_system_dns(primary_dns: str, secondary_dns: str | None = None) -> tuple[bool, str]:
    """Apply DNS servers to active system network interface and flush DNS cache."""
    primary_dns = primary_dns.strip()
    if not IPV4_RE.match(primary_dns):
        return False, f"'{primary_dns}' is not a valid IPv4 address for direct OS DNS assignment."

    if secondary_dns and not IPV4_RE.match(secondary_dns.strip()):
        secondary_dns = None

    system = platform.system().lower()
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)

    try:
        if system == "windows":
            interfaces = _get_windows_active_interfaces()
            if not interfaces:
                return False, "No active (Connected) network interface found on Windows."

            applied_on: list[str] = []
            for iface in interfaces:
                r1 = subprocess.run(
                    ["netsh", "interface", "ip", "set", "dns", f"name={iface}", "static", primary_dns, "primary"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    creationflags=flags,
                )
                if r1.returncode != 0:
                    err = (r1.stderr or r1.stdout or "Run Python/terminal as Administrator.").strip()
                    return False, f"Failed on '{iface}': {err}"

                if secondary_dns and secondary_dns != primary_dns:
                    subprocess.run(
                        ["netsh", "interface", "ip", "add", "dns", f"name={iface}", secondary_dns, "index=2"],
                        capture_output=True,
                        text=True,
                        timeout=10,
                        creationflags=flags,
                    )
                applied_on.append(iface)

            subprocess.run(
                ["ipconfig", "/flushdns"],
                capture_output=True,
                text=True,
                timeout=8,
                creationflags=flags,
            )
            sec_msg = f" + {secondary_dns}" if secondary_dns and secondary_dns != primary_dns else ""
            return True, f"Applied {primary_dns}{sec_msg} on: {', '.join(applied_on)} (DNS cache flushed)."

        elif system == "darwin":
            svc_proc = subprocess.run(
                ["networksetup", "-listallnetworkservices"],
                capture_output=True,
                text=True,
                timeout=8,
            )
            services = [
                ln.strip()
                for ln in svc_proc.stdout.splitlines()
                if ln.strip() and not ln.startswith("An asterisk") and not ln.startswith("*")
            ]
            if not services:
                return False, "No macOS network services found."

            servers = [primary_dns] + ([secondary_dns] if secondary_dns and secondary_dns != primary_dns else [])
            for svc in services[:2]:
                res = subprocess.run(
                    ["networksetup", "-setdnsservers", svc, *servers],
                    capture_output=True,
                    text=True,
                    timeout=8,
                )
                if res.returncode != 0:
                    return False, f"Failed on '{svc}': {(res.stderr or res.stdout).strip()}"

            subprocess.run(["dscacheutil", "-flushcache"], capture_output=True, text=True, timeout=5)
            return True, f"Applied {', '.join(servers)} on macOS network services."

        else:
            used_resolvectl = False
            try:
                iface_proc = subprocess.run(
                    ["resolvectl", "dns"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if iface_proc.returncode == 0:
                    for line in iface_proc.stdout.splitlines():
                        m = re.match(r"^Link\s+\d+\s+\((\S+)\):", line)
                        if m:
                            iface = m.group(1)
                            servers = [primary_dns] + (
                                [secondary_dns] if secondary_dns and secondary_dns != primary_dns else []
                            )
                            r = subprocess.run(
                                ["resolvectl", "dns", iface, *servers],
                                capture_output=True,
                                text=True,
                                timeout=8,
                            )
                            if r.returncode == 0:
                                used_resolvectl = True
            except FileNotFoundError:
                pass

            if used_resolvectl:
                subprocess.run(["resolvectl", "flush-caches"], capture_output=True, text=True, timeout=5)
                return True, f"Applied {primary_dns} via resolvectl."

            lines = [f"nameserver {primary_dns}"]
            if secondary_dns and secondary_dns != primary_dns:
                lines.append(f"nameserver {secondary_dns}")
            try:
                with open("/etc/resolv.conf", "w", encoding="utf-8") as f:
                    f.write("\n".join(lines) + "\n")
                return True, f"Wrote {primary_dns} to /etc/resolv.conf."
            except PermissionError:
                return False, "Permission denied: run as root (sudo) to update DNS on Linux."

    except Exception as exc:
        return False, f"Error applying DNS: {exc}"


def reset_dhcp_dns() -> tuple[bool, str]:
    """Reset system DNS back to automatic (DHCP)."""
    system = platform.system().lower()
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        if system == "windows":
            interfaces = _get_windows_active_interfaces()
            if not interfaces:
                return False, "No active network interface found."
            for iface in interfaces:
                r = subprocess.run(
                    ["netsh", "interface", "ip", "set", "dns", f"name={iface}", "dhcp"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    creationflags=flags,
                )
                if r.returncode != 0:
                    return False, f"Failed on '{iface}': {(r.stderr or r.stdout or 'Run as Administrator.').strip()}"
            subprocess.run(["ipconfig", "/flushdns"], capture_output=True, text=True, timeout=8, creationflags=flags)
            return True, f"Reset DNS to automatic (DHCP) on: {', '.join(interfaces)}."
        elif system == "darwin":
            svc_proc = subprocess.run(["networksetup", "-listallnetworkservices"], capture_output=True, text=True, timeout=8)
            for ln in svc_proc.stdout.splitlines():
                svc = ln.strip()
                if svc and not svc.startswith("An asterisk") and not svc.startswith("*"):
                    subprocess.run(["networksetup", "-setdnsservers", svc, "Empty"], capture_output=True, text=True, timeout=8)
            return True, "Reset macOS DNS to automatic."
        else:
            return False, "Use your network manager or DHCP client to restore automatic DNS on Linux."
    except Exception as exc:
        return False, f"Error resetting DNS: {exc}"


def get_system_dns() -> list[str]:
    """Detect active DNS server addresses on Windows, macOS, or Linux."""
    system = platform.system().lower()
    dns_servers: list[str] = []
    ip_pattern = re.compile(
        r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
        r"|\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b"
    )

    try:
        if system == "windows":
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            proc = subprocess.run(
                ["ipconfig", "/all"],
                capture_output=True,
                text=True,
                timeout=8,
                creationflags=flags,
            )
            capture_block = False
            for line in proc.stdout.splitlines():
                if "DNS Servers" in line:
                    capture_block = True
                    dns_servers.extend(ip_pattern.findall(line))
                elif capture_block:
                    if line.startswith("   ") and ":" not in line:
                        dns_servers.extend(ip_pattern.findall(line))
                    else:
                        capture_block = False

        elif system == "darwin":
            proc = subprocess.run(
                ["scutil", "--dns"],
                capture_output=True,
                text=True,
                timeout=8,
            )
            for line in proc.stdout.splitlines():
                if "nameserver[" in line:
                    dns_servers.extend(ip_pattern.findall(line))

        else:
            try:
                proc = subprocess.run(
                    ["resolvectl", "dns"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    for line in proc.stdout.splitlines():
                        dns_servers.extend(ip_pattern.findall(line))
            except FileNotFoundError:
                pass

            if not dns_servers:
                try:
                    with open("/etc/resolv.conf", "r", encoding="utf-8") as f:
                        for line in f:
                            stripped = line.strip()
                            if stripped.startswith("nameserver"):
                                dns_servers.extend(ip_pattern.findall(stripped))
                except OSError:
                    pass
    except Exception:
        pass

    seen = set()
    unique_dns = []
    for addr in dns_servers:
        if addr not in seen:
            seen.add(addr)
            unique_dns.append(addr)
    return unique_dns


def _encode_dns_query(domain: str, tx_id: int, qtype: int = 1) -> bytes:
    """Build a standard RFC 1035 UDP DNS query packet (A record by default)."""
    header = struct.pack("!HHHHHH", tx_id, 0x0100, 1, 0, 0, 0)
    labels = []
    for label in domain.strip(".").split("."):
        if not label:
            continue
        encoded = label.encode("ascii")
        if len(encoded) > 63:
            raise ValueError("DNS label exceeds 63 bytes")
        labels.append(bytes([len(encoded)]) + encoded)
    qname = b"".join(labels) + b"\x00"
    return header + qname + struct.pack("!HH", qtype, 1)


def _parse_dns_response(packet: bytes, expected_tx_id: int) -> tuple[bool, int]:
    """Return (is_valid_response, rcode)."""
    if len(packet) < 12:
        return False, -1
    resp_id, flags, _, _, _, _ = struct.unpack("!HHHHHH", packet[:12])
    is_response = bool(flags & 0x8000)
    rcode = flags & 0x000F
    return (resp_id == expected_tx_id and is_response), rcode


def _build_result(
    target: str,
    mode_label: str,
    rtts: list[float],
    attempts: int,
    display_target: str | None = None,
) -> dict:
    """Compute latency stats, jitter, loss, and quality score from RTT samples."""
    succeeded = len(rtts)
    loss_pct = ((attempts - succeeded) / attempts) * 100.0
    label_target = display_target if display_target is not None else target

    if succeeded == 0:
        return {
            "target": target,
            "display_target": label_target,
            "mode": mode_label,
            "avg_ms": None,
            "min_ms": None,
            "max_ms": None,
            "jitter_ms": None,
            "loss_pct": 100.0,
            "score": 0.0,
            "status": "Unreachable",
        }

    avg_ms = statistics.mean(rtts)
    min_ms = min(rtts)
    max_ms = max(rtts)
    jitter_ms = (max_ms - min_ms) if len(rtts) > 1 else 0.0

    score = (
        100.0
        - (loss_pct * 1.1)
        - (avg_ms * 0.25)
        - (jitter_ms * 0.35)
    )
    score = max(0.0, min(100.0, score))

    if loss_pct == 0 and avg_ms <= 35 and jitter_ms <= 10:
        status = "Excellent"
    elif loss_pct <= 10 and avg_ms <= 80:
        status = "Good"
    elif loss_pct < 50 and avg_ms <= 180:
        status = "Fair"
    else:
        status = "Poor"

    return {
        "target": target,
        "display_target": label_target,
        "mode": mode_label,
        "avg_ms": round(avg_ms, 1),
        "min_ms": round(min_ms, 1),
        "max_ms": round(max_ms, 1),
        "jitter_ms": round(jitter_ms, 1),
        "loss_pct": round(loss_pct, 1),
        "score": round(score, 1),
        "status": status,
    }


def ping_icmp(target: str, count: int = 4, timeout_sec: float = 1.5) -> dict:
    """Measure latency using OS ICMP ping."""
    system = platform.system().lower()
    rtts: list[float] = []

    if system == "windows":
        timeout_ms = max(200, int(timeout_sec * 1000))
        cmd = ["ping", "-n", str(count), "-w", str(timeout_ms), target]
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        time_re = re.compile(r"(?:time|زمان)[=<](\d+(?:\.\d+)?)\s*ms", re.IGNORECASE)
        instant_re = re.compile(r"(?:time|زمان)<1\s*ms", re.IGNORECASE)
    elif system == "darwin":
        timeout_ms = max(200, int(timeout_sec * 1000))
        cmd = ["ping", "-c", str(count), "-W", str(timeout_ms), target]
        flags = 0
        time_re = re.compile(r"time=(\d+(?:\.\d+)?)\s*ms", re.IGNORECASE)
        instant_re = None
    else:
        w_sec = max(1, int(round(timeout_sec)))
        cmd = ["ping", "-c", str(count), "-W", str(w_sec), target]
        flags = 0
        time_re = re.compile(r"time=(\d+(?:\.\d+)?)\s*ms", re.IGNORECASE)
        instant_re = None

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=count * (timeout_sec + 1.5) + 3,
            creationflags=flags,
        )
        for line in (proc.stdout or "").splitlines():
            if instant_re and instant_re.search(line):
                rtts.append(0.5)
                continue
            match = time_re.search(line)
            if match:
                rtts.append(float(match.group(1)))
    except Exception:
        rtts = []

    return _build_result(target, "ICMP", rtts, count)


def ping_tcp(
    target: str,
    port: int = 53,
    count: int = 4,
    timeout_sec: float = 1.5,
    display_target: str | None = None,
) -> dict:
    """Measure TCP three-way handshake latency to a target IP/host and port."""
    rtts: list[float] = []

    for _ in range(count):
        start = time.perf_counter()
        try:
            with socket.create_connection((target, port), timeout=timeout_sec):
                elapsed_ms = (time.perf_counter() - start) * 1000.0
                rtts.append(elapsed_ms)
        except OSError:
            pass

    return _build_result(target, f"TCP:{port}", rtts, count, display_target=display_target)


def _query_dns_once(resolver: str, domain: str, timeout_sec: float = 1.5) -> tuple[float | None, int]:
    """Send one DNS A query to resolver and return (rtt_ms_or_None, rcode)."""
    try:
        addr_info = socket.getaddrinfo(resolver, 53, type=socket.SOCK_DGRAM)
        if not addr_info:
            return None, -1
        family, sock_type, proto, _, sockaddr = addr_info[0]
    except OSError:
        return None, -1

    tx_id = random.randint(1, 65535)
    try:
        packet = _encode_dns_query(domain, tx_id, qtype=1)
    except ValueError:
        return None, -1

    sock = socket.socket(family, sock_type, proto)
    sock.settimeout(timeout_sec)
    try:
        start = time.perf_counter()
        sock.sendto(packet, sockaddr)
        while True:
            data, _ = sock.recvfrom(4096)
            valid, rcode = _parse_dns_response(data, tx_id)
            if valid:
                elapsed_ms = (time.perf_counter() - start) * 1000.0
                return elapsed_ms, rcode
    except OSError:
        return None, -1
    finally:
        sock.close()


def benchmark_dns(
    resolver: str,
    domain: str = "www.cloudflare.com",
    count: int = 4,
    timeout_sec: float = 1.5,
) -> dict:
    """Measure UDP DNS query response time against a resolver IP/host on port 53."""
    rtts: list[float] = []
    for _ in range(count):
        rtt, rcode = _query_dns_once(resolver, domain, timeout_sec=timeout_sec)
        if rtt is not None and rcode in (0, 3):
            rtts.append(rtt)

    return _build_result(resolver, "DNS:53", rtts, count)


def benchmark_gaming_dns(
    resolver: str,
    domains: list[str] | None = None,
    count: int = 3,
    timeout_sec: float = 1.5,
) -> dict:
    """Evaluate a DNS resolver for online gaming & EA services across EA/gaming domains."""
    target_domains = domains or EA_GAME_DOMAINS
    rtts: list[float] = []
    total_attempts = len(target_domains) * count
    bad_responses = 0

    for dom in target_domains:
        for _ in range(count):
            rtt, rcode = _query_dns_once(resolver, dom, timeout_sec=timeout_sec)
            if rtt is not None and rcode == 0:
                rtts.append(rtt)
            else:
                bad_responses += 1

    base = _build_result(resolver, "EA-DNS", rtts, total_attempts)

    if rtts:
        non_ok_ratio = bad_responses / total_attempts
        extra_penalty = non_ok_ratio * 25.0
        base["score"] = round(max(0.0, base["score"] - extra_penalty), 1)
        if non_ok_ratio > 0.25 and base["status"] in ("Excellent", "Good"):
            base["status"] = "Fair"

    return base


class NetworkMonitorApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("PulsePing — Multi-Port Scanner, Public IP, DNS & System DNS")
        self.root.geometry("1180x820")
        self.root.minsize(1020, 690)

        self.bg_main = "#0b1120"
        self.bg_card = "#131c31"
        self.bg_input = "#070c17"
        self.fg_text = "#f1f5f9"
        self.fg_muted = "#94a3b8"
        self.accent = "#38bdf8"
        self.accent_hover = "#0284c7"
        self.success = "#22c55e"
        self.warning = "#f59e0b"
        self.danger = "#ef4444"
        self.border = "#26344d"

        self.root.configure(bg=self.bg_main)
        self._is_running = False
        self._ranked_results: list[dict] = []

        self._configure_styles()
        self._build_ui()
        self._build_context_menu()
        self.refresh_network_identity()
        self._on_mode_change()

    def _configure_styles(self) -> None:
        style = ttk.Style(self.root)
        style.theme_use("clam")

        style.configure(
            "Dark.Treeview",
            background=self.bg_card,
            foreground=self.fg_text,
            fieldbackground=self.bg_card,
            bordercolor=self.border,
            rowheight=28,
            font=("Segoe UI", 9),
        )
        style.configure(
            "Dark.Treeview.Heading",
            background="#17223b",
            foreground=self.accent,
            bordercolor=self.border,
            font=("Segoe UI", 9, "bold"),
            relief="flat",
        )
        style.map(
            "Dark.Treeview",
            background=[("selected", "#1d4ed8")],
            foreground=[("selected", "#ffffff")],
        )
        style.map(
            "Dark.Treeview.Heading",
            background=[("active", "#1e293b")],
        )

        style.configure(
            "Dark.TCombobox",
            fieldbackground=self.bg_input,
            background=self.bg_card,
            foreground=self.fg_text,
            arrowcolor=self.accent,
            bordercolor=self.border,
        )
        style.map(
            "Dark.TCombobox",
            fieldbackground=[("readonly", self.bg_input)],
            foreground=[("readonly", self.fg_text)],
        )

        style.configure(
            "Accent.TButton",
            background=self.accent,
            foreground="#06283d",
            font=("Segoe UI", 10, "bold"),
            padding=(14, 7),
            borderwidth=0,
        )
        style.map(
            "Accent.TButton",
            background=[("active", self.accent_hover), ("disabled", "#334155")],
            foreground=[("disabled", "#94a3b8")],
        )

        style.configure(
            "Success.TButton",
            background=self.success,
            foreground="#052e16",
            font=("Segoe UI", 9, "bold"),
            padding=(11, 5),
            borderwidth=0,
        )
        style.map(
            "Success.TButton",
            background=[("active", "#16a34a"), ("disabled", "#334155")],
            foreground=[("disabled", "#94a3b8")],
        )

        style.configure(
            "Secondary.TButton",
            background="#1e293b",
            foreground=self.fg_text,
            font=("Segoe UI", 9, "bold"),
            padding=(10, 5),
            borderwidth=0,
        )
        style.map(
            "Secondary.TButton",
            background=[("active", "#334155"), ("disabled", "#131c31")],
        )

    def _build_ui(self) -> None:
        outer = tk.Frame(self.root, bg=self.bg_main, padx=18, pady=14)
        outer.pack(fill="both", expand=True)

        header_frame = tk.Frame(outer, bg=self.bg_main)
        header_frame.pack(fill="x", pady=(0, 10))

        title_box = tk.Frame(header_frame, bg=self.bg_main)
        title_box.pack(side="left")

        tk.Label(
            title_box,
            text="PulsePing",
            font=("Segoe UI", 20, "bold"),
            fg=self.fg_text,
            bg=self.bg_main,
        ).pack(side="left")

        tk.Label(
            title_box,
            text="  Multi-Port Ranker, Public IP, DNS Benchmark & System DNS Setter",
            font=("Segoe UI", 10),
            fg=self.fg_muted,
            bg=self.bg_main,
        ).pack(side="left", pady=(8, 0))

        priv_text = "Privilege: Admin / Root" if is_admin() else "Privilege: Standard (Auto-UAC)"
        priv_color = self.success if is_admin() else self.accent
        tk.Label(
            header_frame,
            text=priv_text,
            font=("Consolas", 9, "bold"),
            fg=priv_color,
            bg=self.bg_main,
        ).pack(side="right", pady=(8, 0))

        net_card = tk.Frame(
            outer,
            bg=self.bg_card,
            highlightbackground=self.border,
            highlightthickness=1,
            padx=12,
            pady=9,
        )
        net_card.pack(fill="x", pady=(0, 10))

        info_col = tk.Frame(net_card, bg=self.bg_card)
        info_col.pack(side="left", fill="x", expand=True)

        pub_row = tk.Frame(info_col, bg=self.bg_card)
        pub_row.pack(fill="x", pady=(0, 3))

        tk.Label(
            pub_row,
            text="Public Internet IP:",
            font=("Segoe UI", 9, "bold"),
            fg=self.success,
            bg=self.bg_card,
        ).pack(side="left")

        self.public_ip_var = tk.StringVar(value="Detecting...")
        tk.Label(
            pub_row,
            textvariable=self.public_ip_var,
            font=("Consolas", 10, "bold"),
            fg=self.fg_text,
            bg=self.bg_card,
            padx=8,
        ).pack(side="left")

        dns_row = tk.Frame(info_col, bg=self.bg_card)
        dns_row.pack(fill="x")

        tk.Label(
            dns_row,
            text="Active System DNS:",
            font=("Segoe UI", 9, "bold"),
            fg=self.accent,
            bg=self.bg_card,
        ).pack(side="left")

        self.dns_var = tk.StringVar(value="Detecting...")
        tk.Label(
            dns_row,
            textvariable=self.dns_var,
            font=("Consolas", 9),
            fg=self.fg_text,
            bg=self.bg_card,
            padx=8,
        ).pack(side="left", fill="x", expand=True)

        btn_col = tk.Frame(net_card, bg=self.bg_card)
        btn_col.pack(side="right")

        self.btn_dns = ttk.Button(
            btn_col,
            text="Refresh IP & DNS",
            style="Secondary.TButton",
            command=self.refresh_network_identity,
        )
        self.btn_dns.pack(side="left", padx=(0, 6))

        self.btn_apply_best = ttk.Button(
            btn_col,
            text="Apply #1 Best DNS",
            style="Success.TButton",
            command=self.apply_best_dns,
        )
        self.btn_apply_best.pack(side="left", padx=(0, 6))

        self.btn_apply_selected = ttk.Button(
            btn_col,
            text="Apply Selected",
            style="Secondary.TButton",
            command=self.apply_selected_dns,
        )
        self.btn_apply_selected.pack(side="left", padx=(0, 6))

        self.btn_reset_dhcp = ttk.Button(
            btn_col,
            text="Reset DHCP",
            style="Secondary.TButton",
            command=self.reset_dns_auto,
        )
        self.btn_reset_dhcp.pack(side="left")

        input_card = tk.Frame(
            outer,
            bg=self.bg_card,
            highlightbackground=self.border,
            highlightthickness=1,
            padx=12,
            pady=10,
        )
        input_card.pack(fill="x", pady=(0, 10))

        top_row = tk.Frame(input_card, bg=self.bg_card)
        top_row.pack(fill="x", pady=(0, 6))

        self.input_title_label = tk.Label(
            top_row,
            text="Target IPs / DNS Resolvers / Domains:",
            font=("Segoe UI", 9, "bold"),
            fg=self.fg_text,
            bg=self.bg_card,
        )
        self.input_title_label.pack(side="left")

        tk.Label(
            top_row,
            text="Rounds:",
            font=("Segoe UI", 9),
            fg=self.fg_muted,
            bg=self.bg_card,
        ).pack(side="right", padx=(8, 4))

        self.packet_count = tk.Spinbox(
            top_row,
            from_=1,
            to=20,
            width=4,
            bg=self.bg_input,
            fg=self.fg_text,
            insertbackground=self.fg_text,
            buttonbackground=self.border,
            relief="flat",
            font=("Segoe UI", 9, "bold"),
        )
        self.packet_count.delete(0, "end")
        self.packet_count.insert(0, "4")
        self.packet_count.pack(side="right")

        self.param_label = tk.Label(
            top_row,
            text="TCP Ports:",
            font=("Segoe UI", 9),
            fg=self.accent,
            bg=self.bg_card,
        )
        self.param_label.pack(side="right", padx=(8, 4))

        port_values = [f"{p} ({desc})" for p, desc in COMMON_TCP_PORTS]
        self.port_var = tk.StringVar(value=port_values[0])
        self.port_combo = ttk.Combobox(
            top_row,
            textvariable=self.port_var,
            values=port_values,
            width=22,
            style="Dark.TCombobox",
            font=("Consolas", 9, "bold"),
        )

        self.multi_ports_var = tk.StringVar(value=DEFAULT_MULTI_PORTS_TEXT)
        self.multi_ports_entry = tk.Entry(
            top_row,
            textvariable=self.multi_ports_var,
            width=28,
            bg=self.bg_input,
            fg=self.accent,
            insertbackground=self.fg_text,
            highlightbackground=self.border,
            highlightthickness=1,
            relief="flat",
            font=("Consolas", 9, "bold"),
        )
        self.multi_ports_entry.pack(side="right")

        self.domain_var = tk.StringVar(value="www.cloudflare.com")
        self.domain_entry = tk.Entry(
            top_row,
            textvariable=self.domain_var,
            width=22,
            bg=self.bg_input,
            fg=self.fg_text,
            insertbackground=self.fg_text,
            highlightbackground=self.border,
            highlightthickness=1,
            relief="flat",
            font=("Consolas", 9, "bold"),
        )

        self.ea_domains_var = tk.StringVar(value=", ".join(EA_GAME_DOMAINS))
        self.ea_domains_entry = tk.Entry(
            top_row,
            textvariable=self.ea_domains_var,
            width=28,
            bg=self.bg_input,
            fg=self.accent,
            insertbackground=self.fg_text,
            highlightbackground=self.border,
            highlightthickness=1,
            relief="flat",
            font=("Consolas", 9),
        )

        tk.Label(
            top_row,
            text="Mode:",
            font=("Segoe UI", 9),
            fg=self.fg_muted,
            bg=self.bg_card,
        ).pack(side="right", padx=(8, 4))

        self.mode_var = tk.StringVar(value="TCP Multi-Port")
        self.mode_combo = ttk.Combobox(
            top_row,
            textvariable=self.mode_var,
            values=["TCP Multi-Port", "TCP Connect", "EA / Online Gaming DNS", "DNS Query", "ICMP Ping"],
            state="readonly",
            width=21,
            style="Dark.TCombobox",
            font=("Segoe UI", 9, "bold"),
        )
        self.mode_combo.pack(side="right")
        self.mode_combo.bind("<<ComboboxSelected>>", lambda _e: self._on_mode_change())

        self.ip_text = tk.Text(
            input_card,
            height=3,
            bg=self.bg_input,
            fg=self.fg_text,
            insertbackground=self.fg_text,
            highlightbackground=self.border,
            highlightthickness=1,
            relief="flat",
            font=("Consolas", 10),
            padx=10,
            pady=6,
            undo=True,
        )
        self.ip_text.pack(fill="x", pady=(0, 8))
        self.ip_text.insert("1.0", "1.1.1.1")

        self.ip_text.bind("<Control-a>", self._select_all)
        self.ip_text.bind("<Control-A>", self._select_all)
        self.ip_text.bind("<Control-v>", self._paste_clipboard)
        self.ip_text.bind("<Control-V>", self._paste_clipboard)
        self.ip_text.bind("<Control-c>", self._copy_selection)
        self.ip_text.bind("<Control-C>", self._copy_selection)
        self.ip_text.bind("<Control-x>", self._cut_selection)
        self.ip_text.bind("<Control-X>", self._cut_selection)
        self.ip_text.bind("<Button-3>", self._show_context_menu)

        action_row = tk.Frame(input_card, bg=self.bg_card)
        action_row.pack(fill="x")

        self.status_label = tk.Label(
            action_row,
            text="Ready — test one IP across multiple common TCP ports and rank the fastest ports.",
            font=("Segoe UI", 9),
            fg=self.fg_muted,
            bg=self.bg_card,
        )
        self.status_label.pack(side="left")

        self.btn_run = ttk.Button(
            action_row,
            text="Start Test & Rank",
            style="Accent.TButton",
            command=self.start_test,
        )
        self.btn_run.pack(side="right")

        self.btn_clear = ttk.Button(
            action_row,
            text="Clear All",
            style="Secondary.TButton",
            command=self.clear_all,
        )
        self.btn_clear.pack(side="right", padx=(0, 6))

        self.btn_copy_res = ttk.Button(
            action_row,
            text="Copy Ranked",
            style="Secondary.TButton",
            command=self.copy_results,
        )
        self.btn_copy_res.pack(side="right", padx=(0, 6))

        self.btn_common_ports = ttk.Button(
            action_row,
            text="Common Ports",
            style="Secondary.TButton",
            command=self.load_common_ports,
        )
        self.btn_common_ports.pack(side="right", padx=(0, 6))

        self.btn_popular_ips = ttk.Button(
            action_row,
            text="Popular IPs",
            style="Secondary.TButton",
            command=self.load_popular_ips,
        )
        self.btn_popular_ips.pack(side="right", padx=(0, 6))

        self.btn_popular_dns = ttk.Button(
            action_row,
            text="Popular DNS",
            style="Secondary.TButton",
            command=self.load_popular_dns,
        )
        self.btn_popular_dns.pack(side="right", padx=(0, 6))

        self.btn_load_file = ttk.Button(
            action_row,
            text="Load List",
            style="Secondary.TButton",
            command=self.load_ip_file,
        )
        self.btn_load_file.pack(side="right", padx=(0, 6))

        self.btn_paste_ips = ttk.Button(
            action_row,
            text="Paste IPs",
            style="Secondary.TButton",
            command=self.paste_ips_button,
        )
        self.btn_paste_ips.pack(side="right", padx=(0, 6))

        progress_card = tk.Frame(
            outer,
            bg=self.bg_card,
            highlightbackground=self.border,
            highlightthickness=1,
            padx=10,
            pady=8,
        )
        progress_card.pack(fill="both", expand=True, pady=(0, 10))

        prog_header = tk.Frame(progress_card, bg=self.bg_card)
        prog_header.pack(fill="x", pady=(0, 5))

        tk.Label(
            prog_header,
            text="Live Test Progress",
            font=("Segoe UI", 9, "bold"),
            fg=self.accent,
            bg=self.bg_card,
        ).pack(side="left")

        self.progress_counter_var = tk.StringVar(value="0 / 0 completed")
        tk.Label(
            prog_header,
            textvariable=self.progress_counter_var,
            font=("Consolas", 9),
            fg=self.fg_muted,
            bg=self.bg_card,
        ).pack(side="right")

        prog_cols = ("step", "target", "mode", "state", "avg", "jitter", "loss", "score")
        self.progress_tree = ttk.Treeview(
            progress_card,
            columns=prog_cols,
            show="headings",
            style="Dark.Treeview",
            height=5,
        )

        prog_headings = {
            "step": ("#", 45, "center"),
            "target": ("Target / Port", 205, "w"),
            "mode": ("Mode", 95, "center"),
            "state": ("Step Status", 135, "center"),
            "avg": ("Avg (ms)", 90, "center"),
            "jitter": ("Jitter (ms)", 95, "center"),
            "loss": ("Loss (%)", 85, "center"),
            "score": ("Score", 90, "center"),
        }

        for col, (title, width, anchor) in prog_headings.items():
            self.progress_tree.heading(col, text=title, anchor=anchor)
            self.progress_tree.column(col, width=width, anchor=anchor, minwidth=45)

        self.progress_tree.tag_configure("running", foreground=self.accent)
        self.progress_tree.tag_configure("done_ok", foreground=self.success)
        self.progress_tree.tag_configure("done_warn", foreground=self.warning)
        self.progress_tree.tag_configure("done_fail", foreground=self.danger)

        prog_scroll = ttk.Scrollbar(progress_card, orient="vertical", command=self.progress_tree.yview)
        self.progress_tree.configure(yscrollcommand=prog_scroll.set)
        self.progress_tree.pack(side="left", fill="both", expand=True)
        prog_scroll.pack(side="right", fill="y")

        rank_card = tk.Frame(
            outer,
            bg=self.bg_card,
            highlightbackground=self.border,
            highlightthickness=1,
            padx=10,
            pady=8,
        )
        rank_card.pack(fill="both", expand=True)

        tk.Label(
            rank_card,
            text="Final Ranking — Fastest Ports & Targets First",
            font=("Segoe UI", 9, "bold"),
            fg=self.success,
            bg=self.bg_card,
        ).pack(anchor="w", pady=(0, 5))

        rank_cols = ("rank", "target", "mode", "avg", "min", "max", "jitter", "loss", "score", "status")
        self.tree = ttk.Treeview(
            rank_card,
            columns=rank_cols,
            show="headings",
            style="Dark.Treeview",
            height=5,
        )

        rank_headings = {
            "rank": ("Rank", 65, "center"),
            "target": ("Target / Port", 195, "w"),
            "mode": ("Mode", 90, "center"),
            "avg": ("Avg (ms)", 85, "center"),
            "min": ("Min (ms)", 85, "center"),
            "max": ("Max (ms)", 85, "center"),
            "jitter": ("Jitter (ms)", 90, "center"),
            "loss": ("Loss (%)", 80, "center"),
            "score": ("Score", 80, "center"),
            "status": ("Quality", 110, "center"),
        }

        for col, (title, width, anchor) in rank_headings.items():
            self.tree.heading(col, text=title, anchor=anchor)
            self.tree.column(col, width=width, anchor=anchor, minwidth=55)

        self.tree.tag_configure("top1", foreground=self.success)
        self.tree.tag_configure("good", foreground=self.accent)
        self.tree.tag_configure("fair", foreground=self.warning)
        self.tree.tag_configure("bad", foreground=self.danger)

        rank_scroll = ttk.Scrollbar(rank_card, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=rank_scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        rank_scroll.pack(side="right", fill="y")

    def _parse_port_value(self) -> int:
        raw = self.port_var.get().strip()
        match = re.match(r"^(\d+)", raw)
        if not match:
            raise ValueError
        port = int(match.group(1))
        if port < 1 or port > 65535:
            raise ValueError
        return port

    def _parse_multi_ports(self) -> list[int]:
        raw = self.multi_ports_var.get().strip()
        tokens = re.split(r"[\s,;]+", raw)
        ports: list[int] = []
        seen: set[int] = set()
        for tok in tokens:
            if not tok:
                continue
            m = re.match(r"^(\d+)", tok.strip())
            if not m:
                raise ValueError(f"Invalid port token: '{tok}'")
            p = int(m.group(1))
            if p < 1 or p > 65535:
                raise ValueError(f"Port out of range (1-65535): {p}")
            if p not in seen:
                seen.add(p)
                ports.append(p)
        if not ports:
            raise ValueError("Please enter at least one TCP port.")
        return ports

    def load_common_ports(self) -> None:
        self.multi_ports_var.set(DEFAULT_MULTI_PORTS_TEXT)
        self.mode_var.set("TCP Multi-Port")
        self._on_mode_change()
        self.status_label.config(
            text=f"Loaded {len(COMMON_TCP_PORTS)} common TCP ports ({DEFAULT_MULTI_PORTS_TEXT}).",
            fg=self.accent,
        )

    def refresh_network_identity(self) -> None:
        self.public_ip_var.set("Detecting...")
        self.dns_var.set("Detecting...")
        self.root.update_idletasks()

        servers = get_system_dns()
        if servers:
            self.dns_var.set("  |  ".join(servers))
        else:
            self.dns_var.set("Not detected (DHCP / Custom interface)")

        threading.Thread(target=self._worker_fetch_public_ip, daemon=True).start()

    def _worker_fetch_public_ip(self) -> None:
        pub_ip = get_public_ip()
        display = pub_ip if pub_ip else "Unavailable (Check internet)"
        color = self.success if pub_ip else self.warning
        self.root.after(0, lambda d=display, c=color: self._set_public_ip_ui(d, c))

    def _set_public_ip_ui(self, text: str, color: str) -> None:
        self.public_ip_var.set(text)
        for child in self.root.winfo_children():
            self._recolor_public_ip_label(child, color)

    def _recolor_public_ip_label(self, widget: tk.Misc, color: str) -> None:
        if isinstance(widget, tk.Label) and widget.cget("textvariable") == str(self.public_ip_var):
            widget.config(fg=color)
        for sub in widget.winfo_children():
            self._recolor_public_ip_label(sub, color)

    def _get_reachable_dns_candidates(self) -> list[str]:
        return [
            r["target"]
            for r in self._ranked_results
            if r.get("avg_ms") is not None and IPV4_RE.match(str(r.get("target", "")))
        ]

    def apply_best_dns(self) -> None:
        candidates = self._get_reachable_dns_candidates()
        if not candidates:
            messagebox.showwarning("No Ranked DNS", "Run a DNS test first so a reachable IPv4 DNS server is ranked #1.")
            return
        primary = candidates[0]
        secondary = candidates[1] if len(candidates) > 1 else None
        self._apply_dns_pair(primary, secondary)

    def apply_selected_dns(self) -> None:
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("Select a Row", "Click a DNS row in the Final Ranking table first.")
            return
        vals = self.tree.item(sel[0], "values")
        if len(vals) < 2:
            return
        primary = str(vals[1]).strip()
        if not IPV4_RE.match(primary):
            messagebox.showwarning("Invalid IPv4", f"'{primary}' is not a valid IPv4 DNS address.")
            return

        candidates = [c for c in self._get_reachable_dns_candidates() if c != primary]
        secondary = candidates[0] if candidates else None
        self._apply_dns_pair(primary, secondary)

    def _apply_dns_pair(self, primary: str, secondary: str | None) -> None:
        if platform.system().lower() == "windows" and not is_admin():
            args = ["--apply-dns", primary]
            if secondary and secondary != primary:
                args.extend(["--secondary", secondary])
            ok, msg = relaunch_as_admin_windows(args)
            if ok:
                self.status_label.config(text=msg, fg=self.accent)
                self.root.destroy()
            else:
                self.status_label.config(text=msg, fg=self.danger)
                messagebox.showerror("Elevation Required", msg)
            return

        ok, msg = apply_system_dns(primary, secondary)
        self.refresh_network_identity()
        if ok:
            self.status_label.config(text=msg, fg=self.success)
            messagebox.showinfo("DNS Applied", msg)
        else:
            self.status_label.config(text=msg, fg=self.danger)
            messagebox.showerror("Could Not Set DNS", msg)

    def reset_dns_auto(self) -> None:
        if platform.system().lower() == "windows" and not is_admin():
            ok, msg = relaunch_as_admin_windows(["--reset-dhcp"])
            if ok:
                self.status_label.config(text=msg, fg=self.accent)
                self.root.destroy()
            else:
                self.status_label.config(text=msg, fg=self.danger)
                messagebox.showerror("Elevation Required", msg)
            return

        ok, msg = reset_dhcp_dns()
        self.refresh_network_identity()
        if ok:
            self.status_label.config(text=msg, fg=self.success)
            messagebox.showinfo("DNS Reset", msg)
        else:
            self.status_label.config(text=msg, fg=self.danger)
            messagebox.showerror("Could Not Reset DNS", msg)

    def _build_context_menu(self) -> None:
        self.ctx_menu = tk.Menu(
            self.root,
            tearoff=0,
            bg=self.bg_card,
            fg=self.fg_text,
            activebackground=self.accent,
            activeforeground="#06283d",
            font=("Segoe UI", 9),
        )
        self.ctx_menu.add_command(label="Paste from Clipboard", command=self._paste_clipboard)
        self.ctx_menu.add_command(label="Copy Selected", command=self._copy_selection)
        self.ctx_menu.add_command(label="Cut Selected", command=self._cut_selection)
        self.ctx_menu.add_separator()
        self.ctx_menu.add_command(label="Select All", command=self._select_all)

    def _show_context_menu(self, event: tk.Event) -> None:
        try:
            self.ctx_menu.tk_popup(event.x_root, event.y_root)
        finally:
            self.ctx_menu.grab_release()

    def _select_all(self, _event: tk.Event | None = None) -> str:
        self.ip_text.tag_add("sel", "1.0", "end-1c")
        self.ip_text.mark_set("insert", "end-1c")
        self.ip_text.see("insert")
        return "break"

    def _copy_selection(self, _event: tk.Event | None = None) -> str:
        try:
            selected = self.ip_text.get("sel.first", "sel.last")
            if selected:
                self.root.clipboard_clear()
                self.root.clipboard_append(selected)
        except tk.TclError:
            pass
        return "break"

    def _cut_selection(self, _event: tk.Event | None = None) -> str:
        try:
            selected = self.ip_text.get("sel.first", "sel.last")
            if selected:
                self.root.clipboard_clear()
                self.root.clipboard_append(selected)
                self.ip_text.delete("sel.first", "sel.last")
        except tk.TclError:
            pass
        return "break"

    def _paste_clipboard(self, _event: tk.Event | None = None) -> str:
        try:
            clip = self.root.clipboard_get()
        except tk.TclError:
            return "break"

        if not clip:
            return "break"

        try:
            self.ip_text.delete("sel.first", "sel.last")
        except tk.TclError:
            pass

        self.ip_text.insert("insert", clip)
        self.ip_text.see("insert")
        return "break"

    def paste_ips_button(self) -> None:
        try:
            clip = self.root.clipboard_get().strip()
        except tk.TclError:
            messagebox.showinfo("Clipboard Empty", "Nothing found in clipboard to paste.")
            return

        if not clip:
            messagebox.showinfo("Clipboard Empty", "Clipboard is empty.")
            return

        current = self.ip_text.get("1.0", "end").strip()
        if not current:
            self.ip_text.insert("1.0", clip)
        else:
            self.ip_text.insert("end", "\n" + clip)
        self.ip_text.see("end")

        count = len(self._parse_targets())
        self.status_label.config(text=f"Pasted from clipboard ({count} unique target(s) ready).", fg=self.accent)

    def load_popular_ips(self) -> None:
        self.ip_text.delete("1.0", "end")
        self.ip_text.insert("1.0", ", ".join(POPULAR_IPS_LIST))
        self.status_label.config(
            text=f"Loaded {len(POPULAR_IPS_LIST)} popular public IPs.",
            fg=self.accent,
        )

    def load_popular_dns(self) -> None:
        combined: list[str] = []
        seen: set[str] = set()
        for addr in get_system_dns() + POPULAR_DNS_RESOLVERS:
            if addr not in seen:
                seen.add(addr)
                combined.append(addr)

        self.ip_text.delete("1.0", "end")
        self.ip_text.insert("1.0", "\n".join(combined))
        self.status_label.config(
            text=f"Loaded {len(combined)} DNS resolvers (including active system DNS).",
            fg=self.accent,
        )

    def load_ip_file(self) -> None:
        path = filedialog.askopenfilename(
            title="Select IP / DNS / Host List File",
            filetypes=[
                ("Text & List files", "*.txt *.csv *.list *.log"),
                ("All files", "*.*"),
            ],
        )
        if not path:
            return

        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                content = f.read().strip()
        except OSError as exc:
            messagebox.showerror("File Error", f"Could not read file:\n{exc}")
            return

        if not content:
            messagebox.showwarning("Empty File", "The selected file is empty.")
            return

        self.ip_text.delete("1.0", "end")
        self.ip_text.insert("1.0", content)
        count = len(self._parse_targets())
        self.status_label.config(
            text=f"Loaded {count} unique target(s) from file.",
            fg=self.accent,
        )

    def copy_results(self) -> None:
        rows = self.tree.get_children()
        if not rows:
            messagebox.showinfo("No Results", "There are no ranked results to copy yet.")
            return

        headers = ["Rank", "Target / Port", "Mode", "Avg (ms)", "Min (ms)", "Max (ms)", "Jitter (ms)", "Loss (%)", "Score", "Quality"]
        lines = ["\t".join(headers)]
        for item_id in rows:
            vals = self.tree.item(item_id, "values")
            lines.append("\t".join(str(v) for v in vals))

        self.root.clipboard_clear()
        self.root.clipboard_append("\n".join(lines))
        self.status_label.config(text=f"Copied {len(rows)} ranked row(s) to clipboard.", fg=self.success)

    def _on_mode_change(self) -> None:
        mode = self.mode_var.get()
        self.port_combo.pack_forget()
        self.multi_ports_entry.pack_forget()
        self.domain_entry.pack_forget()
        self.ea_domains_entry.pack_forget()

        if mode == "TCP Multi-Port":
            self.input_title_label.config(text="Target IP / Host (tested across each port below):")
            self.param_label.config(text="TCP Ports:", fg=self.accent)
            self.multi_ports_entry.pack(side="right")
        elif mode == "TCP Connect":
            self.input_title_label.config(text="Target IPs / Hosts:")
            self.param_label.config(text="TCP Port:", fg=self.fg_text)
            self.port_combo.pack(side="right")
            self.port_combo.config(state="normal")
        elif mode == "DNS Query":
            self.input_title_label.config(text="Target DNS Resolvers:")
            self.param_label.config(text="Domain:", fg=self.fg_text)
            self.domain_entry.pack(side="right")
        elif mode == "EA / Online Gaming DNS":
            self.input_title_label.config(text="Target DNS Resolvers:")
            self.param_label.config(text="EA/Game Hosts:", fg=self.accent)
            self.ea_domains_entry.pack(side="right")
        else:
            self.input_title_label.config(text="Target IPs / Hosts:")
            self.param_label.config(text="TCP Port:", fg=self.fg_muted)
            self.port_combo.pack(side="right")
            self.port_combo.config(state="disabled")

    def clear_all(self) -> None:
        self.ip_text.delete("1.0", "end")
        self._ranked_results = []
        for item in self.progress_tree.get_children():
            self.progress_tree.delete(item)
        for item in self.tree.get_children():
            self.tree.delete(item)
        self.progress_counter_var.set("0 / 0 completed")
        self.status_label.config(text="Cleared input, live progress, and ranking.", fg=self.fg_muted)

    def _parse_targets(self) -> list[str]:
        raw = self.ip_text.get("1.0", "end")
        tokens = re.split(r"[\s,;]+", raw.strip())
        targets = []
        seen = set()
        for tok in tokens:
            t = tok.strip()
            if t and t not in seen:
                seen.add(t)
                targets.append(t)
        return targets

    def _parse_ea_domains(self) -> list[str]:
        raw = self.ea_domains_var.get().strip()
        parts = [p.strip().strip(".") for p in re.split(r"[\s,;]+", raw) if p.strip()]
        return [p for p in parts if "." in p] or EA_GAME_DOMAINS

    def start_test(self) -> None:
        if self._is_running:
            return

        targets = self._parse_targets()
        if not targets:
            messagebox.showwarning("Missing Input", "Please enter, paste, or load at least one target IP or hostname.")
            return

        try:
            count = int(self.packet_count.get())
            if count < 1 or count > 20:
                raise ValueError
        except ValueError:
            messagebox.showwarning("Invalid Rounds", "Rounds count must be between 1 and 20.")
            return

        mode = self.mode_var.get()
        port = 53
        multi_ports: list[int] = []
        domain = "www.cloudflare.com"
        ea_domains = EA_GAME_DOMAINS

        if mode == "TCP Multi-Port":
            try:
                multi_ports = self._parse_multi_ports()
            except ValueError as exc:
                messagebox.showwarning("Invalid Ports", str(exc))
                return
        elif mode == "TCP Connect":
            try:
                port = self._parse_port_value()
            except ValueError:
                messagebox.showwarning("Invalid Port", "TCP port must be a number between 1 and 65535.")
                return
        elif mode == "DNS Query":
            domain = self.domain_var.get().strip().strip(".")
            if not domain or "." not in domain:
                messagebox.showwarning("Invalid Domain", "Please enter a valid domain name.")
                return
        elif mode == "EA / Online Gaming DNS":
            ea_domains = self._parse_ea_domains()

        for item in self.progress_tree.get_children():
            self.progress_tree.delete(item)
        for item in self.tree.get_children():
            self.tree.delete(item)
        self._ranked_results = []

        if mode == "TCP Multi-Port":
            jobs = [(host, p, f"{host}:{p}", f"TCP:{p}") for host in targets for p in multi_ports]
        else:
            mode_badge = (
                f"TCP:{port}" if mode == "TCP Connect"
                else "EA-DNS" if mode == "EA / Online Gaming DNS"
                else "DNS:53" if mode == "DNS Query"
                else "ICMP"
            )
            jobs = [(t, port, t, mode_badge) for t in targets]

        for idx, (_host, _p, label, mb) in enumerate(jobs, start=1):
            self.progress_tree.insert(
                "",
                "end",
                iid=f"row_{idx}",
                values=(idx, label, mb, "Queued", "—", "—", "—", "—"),
            )

        self.progress_counter_var.set(f"0 / {len(jobs)} completed")
        self._is_running = True
        self._set_controls_state(running=True)
        self.status_label.config(
            text=f"Running {mode} across {len(jobs)} check(s)...",
            fg=self.accent,
        )

        threading.Thread(
            target=self._worker_test,
            args=(jobs, count, mode, domain, ea_domains),
            daemon=True,
        ).start()

    def _set_controls_state(self, running: bool) -> None:
        state = "disabled" if running else "normal"
        self.btn_run.config(state=state)
        self.btn_dns.config(state=state)
        self.btn_load_file.config(state=state)
        self.btn_common_ports.config(state=state)
        self.btn_popular_dns.config(state=state)
        self.btn_popular_ips.config(state=state)
        self.btn_paste_ips.config(state=state)
        self.btn_apply_best.config(state=state)
        self.btn_apply_selected.config(state=state)
        self.btn_reset_dhcp.config(state=state)
        self.mode_combo.config(state="disabled" if running else "readonly")
        self.port_combo.config(state="disabled" if running else "normal")
        self.multi_ports_entry.config(state=state)
        self.domain_entry.config(state=state)
        self.ea_domains_entry.config(state=state)
        if not running:
            self._on_mode_change()

    def _update_progress_row(
        self,
        idx: int,
        label: str,
        mode_badge: str,
        state_text: str,
        res: dict | None = None,
        done_count: int = 0,
        total: int = 0,
    ) -> None:
        iid = f"row_{idx}"
        if not self.progress_tree.exists(iid):
            return

        if res is None:
            self.progress_tree.item(
                iid,
                values=(idx, label, mode_badge, state_text, "...", "...", "...", "..."),
                tags=("running",),
            )
            self.status_label.config(text=f"Testing {label} ({idx}/{total})...", fg=self.accent)
        else:
            avg_str = f"{res['avg_ms']}" if res["avg_ms"] is not None else "—"
            jit_str = f"{res['jitter_ms']}" if res["jitter_ms"] is not None else "—"
            loss_str = f"{res['loss_pct']}%"
            score_str = f"{res['score']}/100"

            if res["status"] in ("Unreachable", "Poor"):
                tag = "done_fail"
            elif res["status"] == "Fair":
                tag = "done_warn"
            else:
                tag = "done_ok"

            self.progress_tree.item(
                iid,
                values=(idx, label, mode_badge, state_text, avg_str, jit_str, loss_str, score_str),
                tags=(tag,),
            )
            self.progress_counter_var.set(f"{done_count} / {total} completed")

    def _worker_test(
        self,
        jobs: list[tuple[str, int, str, str]],
        count: int,
        mode: str,
        domain: str,
        ea_domains: list[str],
    ) -> None:
        results: list[dict] = []
        total = len(jobs)

        for idx, (host, port, label, mode_badge) in enumerate(jobs, start=1):
            self.root.after(
                0,
                lambda i=idx, lbl=label, mb=mode_badge, tot=total: self._update_progress_row(
                    i, lbl, mb, "Testing...", None, 0, tot
                ),
            )

            if mode in ("TCP Multi-Port", "TCP Connect"):
                res = ping_tcp(host, port=port, count=count, display_target=label)
            elif mode == "DNS Query":
                res = benchmark_dns(host, domain=domain, count=count)
            elif mode == "EA / Online Gaming DNS":
                res = benchmark_gaming_dns(host, domains=ea_domains, count=count)
            else:
                res = ping_icmp(host, count=count)

            results.append(res)
            done_now = len(results)
            self.root.after(
                0,
                lambda i=idx, lbl=label, mb=mode_badge, r=res, d=done_now, tot=total: self._update_progress_row(
                    i, lbl, mb, f"Done ({r['status']})", r, d, tot
                ),
            )

        results.sort(
            key=lambda r: (
                -r["score"],
                r["avg_ms"] if r["avg_ms"] is not None else 999999.0,
            )
        )

        self.root.after(0, lambda: self._render_final_ranking(results))

    def _render_final_ranking(self, results: list[dict]) -> None:
        self._ranked_results = results
        for item in self.tree.get_children():
            self.tree.delete(item)

        for rank, r in enumerate(results, start=1):
            avg_str = f"{r['avg_ms']}" if r["avg_ms"] is not None else "—"
            min_str = f"{r['min_ms']}" if r["min_ms"] is not None else "—"
            max_str = f"{r['max_ms']}" if r["max_ms"] is not None else "—"
            jit_str = f"{r['jitter_ms']}" if r["jitter_ms"] is not None else "—"
            loss_str = f"{r['loss_pct']}%"
            score_str = f"{r['score']}/100"
            row_target = r.get("display_target", r["target"])

            if r["status"] in ("Unreachable", "Poor"):
                tag = "bad"
            elif rank == 1 and r["status"] in ("Excellent", "Good"):
                tag = "top1"
            elif r["status"] == "Good":
                tag = "good"
            else:
                tag = "fair"

            rank_label = f"#{rank} ★" if rank == 1 and r["avg_ms"] is not None else f"#{rank}"

            self.tree.insert(
                "",
                "end",
                values=(
                    rank_label,
                    row_target,
                    r["mode"],
                    avg_str,
                    min_str,
                    max_str,
                    jit_str,
                    loss_str,
                    score_str,
                    r["status"],
                ),
                tags=(tag,),
            )

        best = results[0] if results else None
        if best and best["avg_ms"] is not None:
            best_label = best.get("display_target", best["target"])
            self.status_label.config(
                text=f"Fastest: {best_label} [{best['mode']}] ({best['avg_ms']} ms avg, Jitter {best['jitter_ms']} ms, Score {best['score']}/100)",
                fg=self.success,
            )
        else:
            self.status_label.config(
                text="Completed — no reachable targets/ports found.",
                fg=self.danger,
            )

        self._is_running = False
        self._set_controls_state(running=False)


def _run_elevated_action(args: argparse.Namespace) -> None:
    """Handle elevated CLI flags (--apply-dns / --reset-dhcp) without opening a duplicate GUI."""
    helper_root = tk.Tk()
    helper_root.withdraw()

    if args.reset_dhcp:
        ok, msg = reset_dhcp_dns()
    elif args.apply_dns:
        ok, msg = apply_system_dns(args.apply_dns, args.secondary)
    else:
        helper_root.destroy()
        return

    if ok:
        messagebox.showinfo("PulsePing DNS", msg, parent=helper_root)
    else:
        messagebox.showerror("PulsePing DNS Error", msg, parent=helper_root)
    helper_root.destroy()


def main() -> None:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--apply-dns", default=None)
    parser.add_argument("--secondary", default=None)
    parser.add_argument("--reset-dhcp", action="store_true")
    args, _unknown = parser.parse_known_args()

    if args.apply_dns or args.reset_dhcp:
        _run_elevated_action(args)
        return

    root = tk.Tk()
    app = NetworkMonitorApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()