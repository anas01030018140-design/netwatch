#!/usr/bin/env python3
"""Quick terminal view of what the collector stored - use it to confirm the backend works.

  python3 tools/show.py                 # last 5 minutes
  python3 tools/show.py --watch         # refresh every 2 s
  python3 tools/show.py --minutes 60
  sudo python3 tools/show.py --set-limit 5000   # daily internet limit alert (MB), 0 = off
"""
import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))
from database import Database  # noqa: E402


def fmt(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def section(title, rows, limit):
    print(f"\n{title}")
    if not rows:
        print("  (empty)")
    for r in rows[:limit]:
        print(f"  {r['name'][:38]:<38} {fmt(r['total']):>10}   v {fmt(r['down']):>9}  ^ {fmt(r['up']):>9}")


def render(db, minutes, limit):
    now = int(time.time())
    since = now - minutes * 60
    t = db.totals(since, now)
    recent = db.rate_series(now - 5, now)
    n = max(1, len(recent))
    down_rate = sum(r[1] for r in recent) / 5
    up_rate = sum(r[2] for r in recent) / 5
    print(f"== NetWatch - last {minutes} min ==")
    print(f"Incoming {fmt(t['down'])}   Outgoing {fmt(t['up'])}   Total {fmt(t['total'])}")
    print(f"WAN {fmt(t['wan'])}   LAN {fmt(t['lan'])}")
    print(f"Now: v {fmt(down_rate)}/s   ^ {fmt(up_rate)}/s")
    section("Apps", db.top_apps(since, now, limit), limit)
    section("Hosts", db.top_hosts(since, now, limit), limit)
    section("Traffic Type", db.top_types(since, now, limit), limit)
    section("Countries", db.top_countries(since, now, limit), limit)
    alerts = db.recent_alerts(5)
    if alerts:
        print("\nAlerts")
        for a in alerts:
            print(f"  {time.strftime('%H:%M:%S', time.localtime(a['ts']))}  {a['message']}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--minutes", type=int, default=5)
    ap.add_argument("--limit", type=int, default=8)
    ap.add_argument("--watch", action="store_true")
    ap.add_argument("--set-limit", type=float, metavar="MB")
    args = ap.parse_args()

    if args.set_limit is not None:
        db = Database()
        db.set_setting("daily_limit_mb", str(args.set_limit))
        print(f"daily limit set to {args.set_limit:.0f} MB")
        return
    try:
        db = Database(readonly=True)
    except Exception as exc:
        sys.exit(f"cannot open database: {exc}\nIs the collector running? (systemctl status netwatch-collector)")
    try:
        while True:
            if args.watch:
                print("\033[H\033[J", end="")
            render(db, args.minutes, args.limit)
            if not args.watch:
                break
            time.sleep(2)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
