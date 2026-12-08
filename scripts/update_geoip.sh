#!/usr/bin/env bash
# Downloads the free DB-IP "Country Lite" database (MMDB, no account/key needed).
# Used offline afterwards - no data is consumed at runtime.
set -euo pipefail
DEST=/var/lib/netwatch/geoip/dbip-country-lite.mmdb
if [ "${1:-}" = "--if-missing" ] && ls "$(dirname "$DEST")"/*.mmdb >/dev/null 2>&1; then exit 0; fi
SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo"
$SUDO mkdir -p "$(dirname "$DEST")"
tmp="$(mktemp)"
trap 'rm -f "$tmp" "$tmp.gz"' EXIT
for off in 0 1 2; do
  ym="$(date -d "$(date +%Y-%m-01) -$off month" +%Y-%m)"
  url="https://download.db-ip.com/free/dbip-country-lite-$ym.mmdb.gz"
  if curl -fL --retry 2 -o "$tmp.gz" "$url"; then
    gunzip -f "$tmp.gz"
    $SUDO install -m 644 "$tmp" "$DEST"
    echo "GeoIP database installed ($ym)"
    exit 0
  fi
done
echo "could not download the GeoIP database" >&2
exit 1
