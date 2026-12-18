#!/usr/bin/env bash
# Start networkviz and print the dashboard URL. Extra args go to networkviz.py
# (e.g. ./run.sh --port 9000 --no-rdns).
cd "$(dirname "$0")" && exec python3 networkviz.py "$@"
