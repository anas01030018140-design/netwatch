"""NetWatch UI - Qt-free helpers (formatting, LAN scan, nftables firewall)."""
from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import subprocess
import zlib
from concurrent.futures import ThreadPoolExecutor, wait
from pathlib import Path

import psutil

# --------------------------------------------------------------------------- formatting
def fmt_bytes(n: float) -> str:
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def fmt_rate(n: float) -> str:
    return fmt_bytes(n) + "/s"


def nice_ceil(v: float) -> float:
    """Round a value up to 1/2/5 x 10^k for graph axes."""
    if v <= 0:
        return 1.0
    mag = 1.0
    while v > 10 * mag:
        mag *= 10
    while v < mag:
        mag /= 10
    for m in (1, 2, 5, 10):
        if v <= m * mag:
            return m * mag
    return 10 * mag


def app_hue(name: str) -> int:
    return zlib.crc32(name.encode()) % 360


COUNTRY_FALLBACK = {"LAN": "Local Network", "--": "Unknown"}


# --------------------------------------------------------------------------- LAN scanner
_OUI: dict[str, str] | None = None


def _load_oui() -> dict[str, str]:
    global _OUI
    if _OUI is not None:
        return _OUI
    _OUI = {}
    for path in ("/usr/share/hwdata/oui.txt", "/usr/share/ieee-data/oui.txt", "/usr/share/misc/oui.txt"):
        if os.path.exists(path):
            try:
                with open(path, encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        m = re.match(r"^([0-9A-F]{2})-([0-9A-F]{2})-([0-9A-F]{2})\s+\(hex\)\s+(.+)$", line)
                        if m:
                            _OUI["".join(m.groups()[:3]).lower()] = m.group(4).strip()
            except OSError:
                pass
            break
    return _OUI


def vendor_of(mac: str) -> str:
    try:
        first = int(mac.split(":")[0], 16)
    except ValueError:
        return ""
    if first & 0x02:
        return "Private (randomized) MAC"
    return _load_oui().get(mac.replace(":", "")[:6].lower(), "")


def parse_neigh(text: str) -> dict[str, str]:
    """`ip neigh` output -> {ip: mac} for resolved entries."""
    out = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 4 and "lladdr" in parts:
            if parts[-1] in ("FAILED", "INCOMPLETE"):
                continue
            out[parts[0]] = parts[parts.index("lladdr") + 1].lower()
    return out


def _run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=kw.pop("timeout", 10), **kw)


def default_network():
    """-> (dev, local_ip, gateway_or_None, IPv4Network)"""
    route = _run(["ip", "-4", "route", "show", "default"]).stdout
    m = re.search(r"default via (\S+) dev (\S+)", route)
    if not m:
        m2 = re.search(r"default dev (\S+)", route)
        if not m2:
            raise RuntimeError("no default route (are you connected?)")
        gw, dev = None, m2.group(1)
    else:
        gw, dev = m.group(1), m.group(2)
    for a in psutil.net_if_addrs().get(dev, []):
        if a.family == socket.AF_INET:
            net = ipaddress.IPv4Interface(f"{a.address}/{a.netmask}").network
            if net.prefixlen < 24:
                net = ipaddress.IPv4Interface(f"{a.address}/24").network
            return dev, a.address, gw, net
    raise RuntimeError(f"no IPv4 address on {dev}")


def _ping(ip: str) -> None:
    try:
        subprocess.run(["ping", "-c", "1", "-W", "1", ip], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=3)
    except Exception:  # noqa: BLE001
        pass


def _rdns(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return ""


def scan_network():
    """Ping sweep (fills the ARP table) then read it. No root needed. -> (devices, subnet_str)"""
    dev, my_ip, gw, net = default_network()
    hosts = [str(h) for h in net.hosts() if str(h) != my_ip]
    with ThreadPoolExecutor(max_workers=64) as ex:
        list(ex.map(_ping, hosts))
    neigh = parse_neigh(_run(["ip", "-4", "neigh", "show", "dev", dev]).stdout)
    ips = sorted(neigh, key=lambda i: ipaddress.ip_address(i))
    ex = ThreadPoolExecutor(max_workers=32)
    futs = {ip: ex.submit(_rdns, ip) for ip in ips}
    wait(list(futs.values()), timeout=3)
    ex.shutdown(wait=False, cancel_futures=True)
    devices = []
    for ip in ips:
        f = futs[ip]
        name = f.result() if f.done() else ""
        note = "Gateway" if ip == gw else ""
        devices.append({"ip": ip, "mac": neigh[ip], "name": name,
                        "vendor": vendor_of(neigh[ip]), "note": note})
    me_mac = ""
    for a in psutil.net_if_addrs().get(dev, []):
        if a.family == psutil.AF_LINK:
            me_mac = a.address.lower()
    devices.insert(0, {"ip": my_ip, "mac": me_mac, "name": socket.gethostname(),
                       "vendor": vendor_of(me_mac) if me_mac else "", "note": "This device"})
    return devices, str(net)


# --------------------------------------------------------------------------- firewall (nftables)
STORE_PATH = Path.home() / ".config" / "netwatch" / "blocked_apps.json"


class BlockStore:
    def __init__(self, path: Path = STORE_PATH):
        self.path = path
        self.apps: dict[str, list[str]] = {}
        try:
            self.apps = json.loads(path.read_text())
        except (OSError, ValueError):
            pass

    def save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self.apps, indent=1))

    def all_ips(self) -> list[str]:
        return sorted({ip for ips in self.apps.values() for ip in ips})


def build_nft_script(ips) -> str:
    v4, v6 = [], []
    for ip in ips:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if not a.is_global or a.is_multicast:  # never touch LAN / loopback / multicast
            continue
        (v4 if a.version == 4 else v6).append(str(a))

    def elems(lst):
        return f"\n        elements = {{ {', '.join(lst)} }}" if lst else ""

    return f"""add table inet netwatch
delete table inet netwatch
table inet netwatch {{
    set blocked4 {{
        type ipv4_addr{elems(v4)}
    }}
    set blocked6 {{
        type ipv6_addr{elems(v6)}
    }}
    chain output {{
        type filter hook output priority 0; policy accept;
        ip daddr @blocked4 drop
        ip6 daddr @blocked6 drop
    }}
    chain input {{
        type filter hook input priority 0; policy accept;
        ip saddr @blocked4 drop
        ip6 saddr @blocked6 drop
    }}
}}
"""


def apply_nft(ips) -> tuple[bool, str]:
    """Replace the `inet netwatch` table through polkit (asks for the password)."""
    ips = list(ips)
    script = build_nft_script(ips) if ips else "add table inet netwatch\ndelete table inet netwatch\n"
    try:
        r = subprocess.run(["pkexec", "nft", "-f", "-"], input=script, capture_output=True,
                           text=True, timeout=120)
    except FileNotFoundError:
        return False, "pkexec / nft not found (sudo pacman -S polkit nftables)"
    except subprocess.TimeoutExpired:
        return False, "timed out waiting for authentication"
    if r.returncode != 0:
        return False, (r.stderr or r.stdout or f"exit code {r.returncode}").strip()
    return True, "ok"
