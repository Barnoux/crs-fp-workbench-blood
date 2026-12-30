#!/bin/sh
# CRS FP Workbench (Blood): check, then serve on http://127.0.0.1:8000.
# Run from the repository root (static assets and demo logs resolve
# relative to the working directory).
set -e
command -v blood >/dev/null 2>&1 || { echo "Error: blood not on PATH." >&2; exit 1; }
blood check
# --release: the debug build serves every page 1.3-1.6x slower (tools/perf_pages.sh).
exec blood run --release
