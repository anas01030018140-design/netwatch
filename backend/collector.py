#!/usr/bin/env python3
"""NetWatch collector daemon.

Captures every packet with an AF_PACKET socket (no scapy needed, very light on CPU),
attributes traffic to applications through psutil's socket->PID table, learns host
names from DNS answers and TLS SNI, resolves countries from an offline GeoIP database
and stores 1-second aggregates in SQLite.

Must run as root (or with CAP_NET_RAW + CAP_SYS_PTRACE + CAP_DAC_READ_SEARCH).
"""
from __future__ import annotations

import argparse
import glob
import ipaddress
import logging
import os
import signal
import socket
import struct
import sys
import threading
import time
from collections import defaultdict
from datetime import datetime
from functools import lru_cache
from pathlib import Path

import psutil

try:
    import maxminddb
except ImportError:  # GeoIP is optional
    maxminddb = None

from database import Database, default_data_dir

log = logging.getLogger("netwatch")

ETH_P_ALL = 0x0003
PACKET_OUTGOING = 4
PACKET_INCOMING = (0, 1, 2)  # host, broadcast, multicast
PROC_RETENTION = 60  # seconds to remember a port->pid mapping after the socket closed
BASELINE_SECONDS = 60  # no "new app" alerts while learning on a fresh database

# ----------------------------------------------------------------------------- protocols
PORT_LABELS = {
    80: "HTTP", 8080: "HTTP", 443: "HTTPS", 8443: "HTTPS",
    53: "DNS", 853: "DNS over TLS", 5353: "mDNS", 5355: "LLMNR",
    22: "SSH", 21: "FTP", 25: "SMTP", 465: "SMTP", 587: "SMTP",
    110: "POP3", 995: "POP3", 143: "IMAP", 993: "IMAP",
    137: "NetBIOS", 138: "NetBIOS", 139: "NetBIOS", 445: "SMB",
    1900: "SSDP", 67: "DHCP", 68: "DHCP", 546: "DHCPv6", 547: "DHCPv6",
    123: "NTP", 1194: "OpenVPN", 51820: "WireGuard", 3389: "RDP",
    51413: "BitTorrent", **{p: "BitTorrent" for p in range(6881, 6890)},
}


def classify(l4: str, lport: int, rport: int) -> str:
    if l4 == "icmp":
        return "ICMP"
    if l4 == "udp" and (rport == 443 or lport == 443):
        return "QUIC"
    return PORT_LABELS.get(rport) or PORT_LABELS.get(lport) or "Other"


@lru_cache(maxsize=65536)
def scope_of(ip: str) -> str:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "LAN"
    if a.is_multicast:
        return "LAN"
    return "WAN" if a.is_global else "LAN"


# ----------------------------------------------------------------------------- GeoIP
class GeoIP:
    def __init__(self, data_dir: Path):
        self.reader = None
        self.path = None
        if maxminddb is None:
            log.warning("python-maxminddb not installed: countries disabled")
            return
        candidates = []
        if os.environ.get("NETWATCH_GEOIP"):
            candidates.append(os.environ["NETWATCH_GEOIP"])
        for pattern in (
            str(data_dir / "geoip" / "*.mmdb"),
            "/var/lib/netwatch/geoip/*.mmdb",
            "/usr/share/GeoIP/*Country*.mmdb",
            os.path.expanduser("~/.local/share/netwatch/geoip/*.mmdb"),
        ):
            candidates.extend(sorted(glob.glob(pattern), reverse=True))
        for path in candidates:
            try:
                self.reader = maxminddb.open_database(path)
                self.path = path
                log.info("GeoIP database: %s", path)
                return
            except Exception as exc:  # noqa: BLE001
                log.warning("cannot open %s: %s", path, exc)
        log.warning("no GeoIP database found - run scripts/update_geoip.sh (countries show as '--')")

    @lru_cache(maxsize=65536)
    def country(self, ip: str) -> str:
        if not self.reader:
            return "--"
        try:
            rec = self.reader.get(ip)
        except Exception:  # noqa: BLE001
            return "--"
        if not rec:
            return "--"
        c = rec.get("country") or rec.get("registered_country") or {}
        return c.get("iso_code") or "--"


# ----------------------------------------------------------------------------- socket -> app
def _proc_info(pid: int):
    try:
        p = psutil.Process(pid)
        exe = ""
        try:
            exe = (p.exe() or "").replace(" (deleted)", "")
        except (psutil.AccessDenied, psutil.ZombieProcess):
            pass
        name = Path(exe).name if exe else p.name()
        if name.startswith(("python", "node", "java")):
            try:
                cmd = p.cmdline()
                script = next((a for a in cmd[1:] if not a.startswith("-")), None)
                if script:
                    name = Path(script).name
            except (psutil.AccessDenied, psutil.ZombieProcess):
                pass
        return name or p.name(), exe
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return None


class ProcessMap:
    """(tcp|udp, local_port) -> pid, remembered for a while after the socket disappears."""

    def __init__(self):
        self._ports: dict[tuple[str, int], tuple[int, float]] = {}
        self._info: dict[int, tuple[str, str]] = {}
        self._lock = threading.Lock()
        self._last = 0.0

    def refresh(self, min_interval: float = 0.0) -> None:
        now = time.time()
        if now - self._last < min_interval:
            return
        self._last = now
        try:
            conns = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, OSError) as exc:
            log.warning("net_connections failed: %s", exc)
            return
        with self._lock:
            for c in conns:
                if c.pid is None or not c.laddr:
                    continue
                l4 = "tcp" if c.type == socket.SOCK_STREAM else "udp"
                self._ports[(l4, c.laddr.port)] = (c.pid, now)
                if c.pid not in self._info:
                    info = _proc_info(c.pid)
                    if info:
                        self._info[c.pid] = info
            stale = [k for k, (_, seen) in self._ports.items() if now - seen > PROC_RETENTION]
            for k in stale:
                del self._ports[k]
            live = {pid for pid, _ in self._ports.values()}
            for pid in [p for p in self._info if p not in live]:
                del self._info[pid]

    def lookup(self, l4: str, port: int):
        with self._lock:
            hit = self._ports.get((l4, port))
            if not hit:
                return None
            return self._info.get(hit[0])


# ----------------------------------------------------------------------------- parsers
def _read_name(msg, off):
    labels = []
    end = None
    for _ in range(128):
        ln = msg[off]
        if ln == 0:
            off += 1
            break
        if ln & 0xC0 == 0xC0:
            ptr = ((ln & 0x3F) << 8) | msg[off + 1]
            if end is None:
                end = off + 2
            off = ptr
            continue
        off += 1
        labels.append(bytes(msg[off:off + ln]).decode("ascii", "replace"))
        off += ln
    else:
        raise ValueError("name loop")
    return ".".join(labels), (end if end is not None else off)


def parse_dns(msg: bytes):
    """DNS/mDNS response -> (name, [ips]) or None."""
    if len(msg) < 12:
        return None
    flags, qd, an = struct.unpack_from("!HHH", msg, 2)[0:3]
    if not flags & 0x8000 or flags & 0xF:
        return None
    off = 12
    qname = None
    for _ in range(qd):
        name, off = _read_name(msg, off)
        off += 4
        qname = qname or name
    ips, owner = [], None
    for _ in range(an):
        name, off = _read_name(msg, off)
        rtype, _cls, _ttl, rdlen = struct.unpack_from("!HHIH", msg, off)
        off += 10
        rdata = msg[off:off + rdlen]
        off += rdlen
        if rtype == 1 and rdlen == 4:
            ips.append(socket.inet_ntop(socket.AF_INET, rdata))
            owner = owner or name
        elif rtype == 28 and rdlen == 16:
            ips.append(socket.inet_ntop(socket.AF_INET6, rdata))
            owner = owner or name
    host = (qname or owner or "").lower().rstrip(".")
    if not host or not ips:
        return None
    return host, ips


def parse_sni(p: bytes):
    """TLS ClientHello -> server name or None."""
    if len(p) < 48 or p[0] != 0x16 or p[5] != 0x01:
        return None
    off = 5 + 4 + 2 + 32
    off += 1 + p[off]
    off += 2 + struct.unpack_from("!H", p, off)[0]
    off += 1 + p[off]
    total = struct.unpack_from("!H", p, off)[0]
    off += 2
    end = min(off + total, len(p))
    while off + 4 <= end:
        etype, elen = struct.unpack_from("!HH", p, off)
        off += 4
        if etype == 0:
            nlen = struct.unpack_from("!H", p, off + 3)[0]
            name = p[off + 5:off + 5 + nlen].decode("ascii", "ignore").lower()
            return name or None
        off += elen
    return None


def parse_packet(data, ethertype: int):
    """Returns (l4proto, src, dst, sport, dport, payload_offset) or None. `data` starts at the IP header."""
    n = len(data)
    if ethertype == 0x0800:
        if n < 20:
            return None
        ihl = (data[0] & 0x0F) * 4
        nh = data[9]
        src = socket.inet_ntop(socket.AF_INET, data[12:16])
        dst = socket.inet_ntop(socket.AF_INET, data[16:20])
        off = ihl
        if struct.unpack_from("!H", data, 6)[0] & 0x1FFF:  # non-first fragment: no L4 header
            return nh, src, dst, 0, 0, n
    elif ethertype == 0x86DD:
        if n < 40:
            return None
        nh = data[6]
        src = socket.inet_ntop(socket.AF_INET6, data[8:24])
        dst = socket.inet_ntop(socket.AF_INET6, data[24:40])
        off = 40
        for _ in range(4):  # skip a few extension headers
            if nh in (0, 43, 60) and off + 2 <= n:
                nh, off = data[off], off + (data[off + 1] + 1) * 8
            elif nh == 44 and off + 8 <= n:
                nh, off = data[off], off + 8
            else:
                break
    else:
        return None
    if nh == 6 and n >= off + 20:
        sport, dport = struct.unpack_from("!HH", data, off)
        return nh, src, dst, sport, dport, off + ((data[off + 12] >> 4) * 4)
    if nh == 17 and n >= off + 8:
        sport, dport = struct.unpack_from("!HH", data, off)
        return nh, src, dst, sport, dport, off + 8
    return nh, src, dst, 0, 0, n


# ----------------------------------------------------------------------------- collector
class Collector:
    def __init__(self, db: Database, geo: GeoIP, procs: ProcessMap):
        self.db, self.geo, self.procs = db, geo, procs
        self.bucket: dict[tuple, list[int]] = defaultdict(lambda: [0, 0])
        self.host_names: dict[str, str] = {}
        self.pending_hosts: dict[str, tuple[str, str]] = {}
        self.started = time.time()
        self.baseline_until = self.started + BASELINE_SECONDS if db.count_apps() == 0 else 0
        self.last_prune = self.last_limit_check = time.time()

    # -- per packet (hot path)
    def handle(self, data, ethertype: int, pkttype: int) -> None:
        if pkttype == PACKET_OUTGOING:
            outgoing = True
        elif pkttype in PACKET_INCOMING:
            outgoing = False
        else:
            return
        try:
            parsed = parse_packet(data, ethertype)
        except (struct.error, IndexError):
            return
        if not parsed:
            return
        nh, src, dst, sport, dport, poff = parsed
        if outgoing:
            rip, lport, rport = dst, sport, dport
        else:
            rip, lport, rport = src, dport, sport
        l4 = "tcp" if nh == 6 else "udp" if nh == 17 else "icmp"
        ptype = classify(l4, lport, rport)
        entry = self.bucket[(l4, lport, rip, ptype)]
        entry[1 if outgoing else 0] += len(data)

        # host name discovery
        try:
            if l4 == "udp" and not outgoing and sport in (53, 5353):
                res = parse_dns(bytes(data[poff:poff + 1400]))
                if res:
                    for ip in res[1]:
                        self._learn_host(ip, res[0], "dns")
            elif l4 == "tcp" and outgoing and len(data) > poff + 6 and data[poff] == 0x16:
                sni = parse_sni(bytes(data[poff:poff + 1500]))
                if sni:
                    self._learn_host(rip, sni, "sni")
        except (struct.error, IndexError, ValueError):
            pass

    def _learn_host(self, ip: str, name: str, source: str) -> None:
        if self.host_names.get(ip) != name:
            if len(self.host_names) > 100_000:
                self.host_names.clear()
            self.host_names[ip] = name
            self.pending_hosts[ip] = (name, source)

    # -- once per second
    def flush(self, now: float) -> None:
        bucket, self.bucket = self.bucket, defaultdict(lambda: [0, 0])
        hosts, self.pending_hosts = self.pending_hosts, {}
        ts = int(now)
        resolved: dict[tuple, tuple | None] = {}
        missing = False
        for l4, lport, _rip, _pt in bucket:
            key = (l4, lport)
            if key not in resolved:
                resolved[key] = ("System", "") if l4 == "icmp" else self.procs.lookup(l4, lport)
                missing |= resolved[key] is None
        if missing:
            self.procs.refresh(min_interval=0.25)
            for key, val in resolved.items():
                if val is None:
                    resolved[key] = self.procs.lookup(*key)

        agg: dict[tuple, list[int]] = defaultdict(lambda: [0, 0])
        exes: dict[str, str] = {}
        for (l4, lport, rip, ptype), (down, up) in bucket.items():
            name, exe = resolved.get((l4, lport)) or ("Unknown", "")
            exes.setdefault(name, exe)
            scope = scope_of(rip)
            country = "LAN" if scope == "LAN" else self.geo.country(rip)
            a = agg[(name, rip, ptype, country, scope)]
            a[0] += down
            a[1] += up

        try:
            self.db.upsert_hosts([(ip, n, s) for ip, (n, s) in hosts.items()], ts)
            self.db.add_traffic(ts, [k + tuple(v) for k, v in agg.items()])
            for name, exe in exes.items():
                if name in ("Unknown", "System"):
                    continue
                if self.db.touch_app(name, exe, ts) and now > self.baseline_until:
                    self.db.add_alert(ts, "new_app", name,
                                      f"{name} connected to the network for the first time")
                    log.info("new app: %s", name)
        except Exception:  # noqa: BLE001
            log.exception("database write failed")

        if now - self.last_prune > 600:
            self.last_prune = now
            self.db.prune(ts)
        if now - self.last_limit_check > 60:
            self.last_limit_check = now
            self._check_limit(now)

    def _check_limit(self, now: float) -> None:
        try:
            limit_mb = float(self.db.get_setting("daily_limit_mb", "0") or 0)
            if limit_mb <= 0:
                return
            today = datetime.fromtimestamp(now).strftime("%Y-%m-%d")
            if self.db.get_setting("limit_alert_date") == today:
                return
            midnight = int(datetime.strptime(today, "%Y-%m-%d").timestamp())
            used = self.db.totals(midnight, int(now))["wan"] / 1024 / 1024
            if used >= limit_mb:
                self.db.add_alert(int(now), "data_limit", None,
                                  f"Daily internet usage reached {used:.0f} MB (limit {limit_mb:.0f} MB)")
                self.db.set_setting("limit_alert_date", today)
        except Exception:  # noqa: BLE001
            log.exception("limit check failed")


def run(args) -> int:
    if os.geteuid() != 0:
        print("NetWatch collector must run as root: sudo python3 collector.py", file=sys.stderr)
        return 1
    os.umask(0o022)
    data_dir = Path(args.data_dir) if args.data_dir else default_data_dir()
    db = Database(data_dir / "netwatch.db")
    geo = GeoIP(data_dir)
    procs = ProcessMap()
    procs.refresh()
    col = Collector(db, geo, procs)

    allow = {i.strip() for i in (args.iface or "").split(",") if i.strip()}
    ignore = {"lo"}
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())

    def refresher():
        while not stop.wait(args.refresh):
            procs.refresh()

    threading.Thread(target=refresher, daemon=True).start()

    sock = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(ETH_P_ALL))
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
    sock.settimeout(0.5)
    buf = bytearray(131072)
    view = memoryview(buf)
    log.info("capturing on %s (data dir %s)", ",".join(sorted(allow)) or "all interfaces", data_dir)

    last_flush = time.time()
    while not stop.is_set():
        try:
            n, addr = sock.recvfrom_into(buf)
            ifname, ethertype, pkttype = addr[0], addr[1], addr[2]
            if ifname not in ignore and (not allow or ifname in allow):
                col.handle(view[:n], ethertype, pkttype)
        except socket.timeout:
            pass
        except OSError as exc:
            log.error("socket error: %s", exc)
            time.sleep(1)
        now = time.time()
        if now - last_flush >= 1.0:
            last_flush = now
            col.flush(now)
    col.flush(time.time())
    db.close()
    log.info("stopped")
    return 0


def main() -> None:
    ap = argparse.ArgumentParser(description="NetWatch collector daemon")
    ap.add_argument("--data-dir", help="default: /var/lib/netwatch")
    ap.add_argument("--iface", help="comma separated interfaces to monitor (default: all except lo). "
                                    "Use this to avoid double counting when a VPN is active.")
    ap.add_argument("--refresh", type=float, default=1.0, help="socket->PID refresh interval (s)")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()
    if not args.iface and os.environ.get("NETWATCH_IFACES"):
        args.iface = os.environ["NETWATCH_IFACES"]
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")
    sys.exit(run(args))


if __name__ == "__main__":
    main()
