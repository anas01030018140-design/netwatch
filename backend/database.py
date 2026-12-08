#!/usr/bin/env python3
"""NetWatch - SQLite storage layer.

Two traffic tables:
  traffic      : 1-second resolution, kept for SEC_RETENTION seconds (live graph / short ranges)
  traffic_min  : 1-minute rollup, kept for MIN_RETENTION_DAYS days (usage / long ranges)
"""
from __future__ import annotations

import os
import sqlite3
import threading
import time
from pathlib import Path

SEC_RETENTION = 6 * 3600
MIN_RETENTION_DAYS = 90
SEC_QUERY_MAX_SPAN = 3600


def default_data_dir() -> Path:
    env = os.environ.get("NETWATCH_DATA")
    if env:
        return Path(env)
    system = Path("/var/lib/netwatch")
    if os.geteuid() == 0 or (system / "netwatch.db").exists():
        return system
    return Path.home() / ".local" / "share" / "netwatch"


SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;

CREATE TABLE IF NOT EXISTS traffic (
    ts        INTEGER NOT NULL,
    app       TEXT    NOT NULL,
    remote_ip TEXT    NOT NULL,
    ptype     TEXT    NOT NULL,
    country   TEXT    NOT NULL,
    scope     TEXT    NOT NULL,
    down      INTEGER NOT NULL DEFAULT 0,
    up        INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_traffic_ts ON traffic(ts);

CREATE TABLE IF NOT EXISTS traffic_min (
    ts        INTEGER NOT NULL,
    app       TEXT    NOT NULL,
    remote_ip TEXT    NOT NULL,
    ptype     TEXT    NOT NULL,
    country   TEXT    NOT NULL,
    scope     TEXT    NOT NULL,
    down      INTEGER NOT NULL DEFAULT 0,
    up        INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (ts, app, remote_ip, ptype, country, scope)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS hosts (
    ip        TEXT PRIMARY KEY,
    hostname  TEXT NOT NULL,
    source    TEXT,
    last_seen INTEGER
);

CREATE TABLE IF NOT EXISTS apps (
    name       TEXT PRIMARY KEY,
    exe        TEXT,
    first_seen INTEGER,
    last_seen  INTEGER
);

CREATE TABLE IF NOT EXISTS alerts (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    ts      INTEGER NOT NULL,
    kind    TEXT    NOT NULL,
    app     TEXT,
    message TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);

CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT
);
"""


class Database:
    def __init__(self, path: str | Path | None = None, readonly: bool = False):
        self.path = Path(path) if path else default_data_dir() / "netwatch.db"
        self.readonly = readonly
        self._lock = threading.RLock()
        if readonly:
            self._conn = sqlite3.connect(
                f"file:{self.path}?mode=ro", uri=True, check_same_thread=False, timeout=5
            )
        else:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(self.path), check_same_thread=False, timeout=10)
            self._conn.executescript(SCHEMA)
            try:
                os.chmod(self.path, 0o644)
            except OSError:
                pass
        self._conn.row_factory = sqlite3.Row

    def close(self):
        with self._lock:
            self._conn.close()

    # ------------------------------------------------------------------ writes
    def add_traffic(self, ts: int, rows) -> None:
        """rows: iterable of (app, remote_ip, ptype, country, scope, down, up)"""
        rows = list(rows)
        if not rows:
            return
        minute = ts - ts % 60
        with self._lock, self._conn:
            self._conn.executemany(
                "INSERT INTO traffic(ts,app,remote_ip,ptype,country,scope,down,up) "
                "VALUES(?,?,?,?,?,?,?,?)",
                [(ts,) + tuple(r) for r in rows],
            )
            self._conn.executemany(
                "INSERT INTO traffic_min(ts,app,remote_ip,ptype,country,scope,down,up) "
                "VALUES(?,?,?,?,?,?,?,?) "
                "ON CONFLICT(ts,app,remote_ip,ptype,country,scope) "
                "DO UPDATE SET down=down+excluded.down, up=up+excluded.up",
                [(minute,) + tuple(r) for r in rows],
            )

    def upsert_hosts(self, items, ts: int) -> None:
        """items: iterable of (ip, hostname, source)"""
        items = list(items)
        if not items:
            return
        with self._lock, self._conn:
            self._conn.executemany(
                "INSERT INTO hosts(ip,hostname,source,last_seen) VALUES(?,?,?,?) "
                "ON CONFLICT(ip) DO UPDATE SET hostname=excluded.hostname, "
                "source=excluded.source, last_seen=excluded.last_seen",
                [(ip, name, src, ts) for ip, name, src in items],
            )

    def touch_app(self, name: str, exe: str, ts: int) -> bool:
        """Returns True if the app was never seen before."""
        with self._lock, self._conn:
            row = self._conn.execute("SELECT 1 FROM apps WHERE name=?", (name,)).fetchone()
            if row:
                self._conn.execute("UPDATE apps SET last_seen=? WHERE name=?", (ts, name))
                return False
            self._conn.execute(
                "INSERT INTO apps(name,exe,first_seen,last_seen) VALUES(?,?,?,?)",
                (name, exe, ts, ts),
            )
            return True

    def count_apps(self) -> int:
        with self._lock:
            return self._conn.execute("SELECT COUNT(*) FROM apps").fetchone()[0]

    def add_alert(self, ts: int, kind: str, app: str | None, message: str) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO alerts(ts,kind,app,message) VALUES(?,?,?,?)", (ts, kind, app, message)
            )

    def get_setting(self, key: str, default: str | None = None) -> str | None:
        with self._lock:
            row = self._conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return row[0] if row else default

    def set_setting(self, key: str, value: str) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO settings(key,value) VALUES(?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, str(value)),
            )

    def prune(self, now: int | None = None) -> None:
        now = int(now or time.time())
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM traffic WHERE ts < ?", (now - SEC_RETENTION,))
            self._conn.execute(
                "DELETE FROM traffic_min WHERE ts < ?", (now - MIN_RETENTION_DAYS * 86400,)
            )
        try:
            self._conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
        except sqlite3.Error:
            pass

    # ----------------------------------------------------------------- queries
    def _range(self, since: int, until: int):
        since, until = int(since), int(until)
        if until - since <= SEC_QUERY_MAX_SPAN and since >= time.time() - SEC_RETENTION:
            return "traffic", since, until
        return "traffic_min", since - since % 60, until

    @staticmethod
    def _where(app: str | None):
        if app:
            return " AND t.app = ?", [app]
        return "", []

    def totals(self, since: int, until: int, app: str | None = None) -> dict:
        tbl, lo, hi = self._range(since, until)
        extra, args = self._where(app)
        with self._lock:
            r = self._conn.execute(
                f"SELECT COALESCE(SUM(down),0), COALESCE(SUM(up),0), "
                f"COALESCE(SUM(CASE WHEN scope='WAN' THEN down+up ELSE 0 END),0), "
                f"COALESCE(SUM(CASE WHEN scope='LAN' THEN down+up ELSE 0 END),0), "
                f"COALESCE(SUM(CASE WHEN scope='WAN' THEN down ELSE 0 END),0), "
                f"COALESCE(SUM(CASE WHEN scope='WAN' THEN up ELSE 0 END),0), "
                f"COALESCE(SUM(CASE WHEN scope='LAN' THEN down ELSE 0 END),0), "
                f"COALESCE(SUM(CASE WHEN scope='LAN' THEN up ELSE 0 END),0) "
                f"FROM {tbl} t WHERE t.ts>=? AND t.ts<=?{extra}",
                [lo, hi] + args,
            ).fetchone()
        return {"down": r[0], "up": r[1], "wan": r[2], "lan": r[3], "total": r[0] + r[1],
                "wan_down": r[4], "wan_up": r[5], "lan_down": r[6], "lan_up": r[7]}

    def rate_series(self, since: int, until: int, bucket: int = 1, app: str | None = None):
        """[(bucket_ts, down_bytes, up_bytes)] - for the live graph and the timeline scrubber."""
        tbl, lo, hi = self._range(since, until)
        bucket = max(1, int(bucket))
        if tbl == "traffic_min":
            bucket = max(bucket, 60)
        extra, args = self._where(app)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT (t.ts/?)*? AS b, SUM(down), SUM(up) FROM {tbl} t "
                f"WHERE t.ts>=? AND t.ts<=?{extra} GROUP BY b ORDER BY b",
                [bucket, bucket, lo, hi] + args,
            ).fetchall()
        return [(r[0], r[1], r[2]) for r in rows]

    def _top(self, column_sql: str, since, until, limit, app, join_hosts=False):
        tbl, lo, hi = self._range(since, until)
        extra, args = self._where(app)
        join = "LEFT JOIN hosts h ON h.ip = t.remote_ip" if join_hosts else ""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT {column_sql} AS name, SUM(t.down) AS down, SUM(t.up) AS up, "
                f"MAX(t.country) AS country "
                f"FROM {tbl} t {join} WHERE t.ts>=? AND t.ts<=?{extra} "
                f"GROUP BY name ORDER BY SUM(t.down)+SUM(t.up) DESC LIMIT ?",
                [lo, hi] + args + [limit],
            ).fetchall()
        return [
            {"name": r["name"], "down": r["down"], "up": r["up"],
             "total": r["down"] + r["up"], "country": r["country"]}
            for r in rows
        ]

    def top_apps(self, since, until, limit=20):
        return self._top("t.app", since, until, limit, None)

    def top_hosts(self, since, until, limit=20, app=None):
        return self._top("COALESCE(h.hostname, t.remote_ip)", since, until, limit, app, True)

    def top_types(self, since, until, limit=20, app=None):
        return self._top("t.ptype", since, until, limit, app)

    def top_countries(self, since, until, limit=20, app=None):
        return self._top("t.country", since, until, limit, app)

    def app_countries(self, since, until, app=None) -> dict:
        """app -> country that received/sent most of its internet traffic."""
        tbl, lo, hi = self._range(since, until)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT app, country, SUM(down+up) AS t FROM {tbl} "
                f"WHERE ts>=? AND ts<=? AND scope='WAN' GROUP BY app, country", (lo, hi)).fetchall()
        best: dict = {}
        for r in rows:
            if r["app"] not in best or r["t"] > best[r["app"]][1]:
                best[r["app"]] = (r["country"], r["t"])
        return {a: v[0] for a, v in best.items()}

    def host_top_apps(self, since, until, app=None) -> dict:
        """host name -> app that used it most."""
        tbl, lo, hi = self._range(since, until)
        extra, args = self._where(app)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT COALESCE(h.hostname, t.remote_ip) AS name, t.app AS app, SUM(t.down+t.up) AS tot "
                f"FROM {tbl} t LEFT JOIN hosts h ON h.ip=t.remote_ip "
                f"WHERE t.ts>=? AND t.ts<=?{extra} GROUP BY name, t.app", [lo, hi] + args).fetchall()
        best: dict = {}
        for r in rows:
            if r["name"] not in best or r["tot"] > best[r["name"]][1]:
                best[r["name"]] = (r["app"], r["tot"])
        return {n: v[0] for n, v in best.items()}

    def top_flows(self, since, until, limit=200):
        """Per (app, host, type) rows - used by the live Connections view."""
        tbl, lo, hi = self._range(since, until)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT t.app AS app, COALESCE(h.hostname, t.remote_ip) AS host, MAX(t.country) AS country, "
                f"t.ptype AS ptype, SUM(t.down) AS down, SUM(t.up) AS up "
                f"FROM {tbl} t LEFT JOIN hosts h ON h.ip=t.remote_ip WHERE t.ts>=? AND t.ts<=? "
                f"GROUP BY t.app, host, t.ptype ORDER BY SUM(t.down)+SUM(t.up) DESC LIMIT ?",
                (lo, hi, limit)).fetchall()
        return [dict(r) for r in rows]

    def remote_ips(self, app: str, since: int, until: int, scope: str = "WAN"):
        tbl, lo, hi = self._range(since, until)
        with self._lock:
            rows = self._conn.execute(
                f"SELECT DISTINCT remote_ip FROM {tbl} WHERE app=? AND scope=? AND ts>=? AND ts<=?",
                (app, scope, lo, hi),
            ).fetchall()
        return [r[0] for r in rows]

    def last_traffic_ts(self):
        with self._lock:
            return self._conn.execute("SELECT MAX(ts) FROM traffic").fetchone()[0]

    def recent_alerts(self, limit=100):
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, ts, kind, app, message FROM alerts ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]
