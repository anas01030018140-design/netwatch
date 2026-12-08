#!/usr/bin/env bash
# Launch the NetWatch window (no root needed - it reads the collector's database)
D="$(dirname "$(readlink -f "$0")")"
PY=python3; [ -x "$D/.venv/bin/python" ] && PY="$D/.venv/bin/python"
exec "$PY" "$D/ui/netwatch_ui.py" "$@"
