#!/usr/bin/env bash
# Run the collector in the foreground (stop the service first: sudo systemctl stop netwatch-collector)
cd "$(dirname "$0")/backend" && exec sudo python3 collector.py -v "$@"
