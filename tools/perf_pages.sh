#!/bin/sh
# Page timings for a running workbench (default http://127.0.0.1:8000).
# The sh twin of tools/perf_pages.ps1 — see that file for the workflow.
#
#   sh tools/perf_pages.sh [BASE] [PROJECT] [SAMPLES] [SAVE.csv] [COMPARE.csv]
set -u
BASE="${1:-http://127.0.0.1:8000}"
P="${2:-1}"
N="${3:-5}"
SAVE="${4:-}"
COMPARE="${5:-}"

body() { curl -s "$BASE$1"; }
ms() { curl -s -o /dev/null -w '%{time_total}\n' "$BASE$1" | awk '{printf "%.0f", $1 * 1000}'; }

RULE=$(body "/p/$P?lens=rules" | grep -o "/p/$P/cluster/[0-9]*" | head -1 | sed 's/.*\///')
UID_=$(body "/p/$P/explore?view=requests&score=5" | grep -o "/p/$P/req/[A-Za-z0-9_-]*" | head -1 | sed 's/.*\///')
[ -n "$RULE" ] && [ -n "$UID_" ] || { echo "no cluster or request link for project $P at $BASE" >&2; exit 1; }

pages="home /
worklist-rules /p/$P?lens=rules
worklist-endpoints /p/$P?lens=endpoints
overview /p/$P/overview
explore-requests /p/$P/explore?view=requests
explore-pivot /p/$P/explore?view=pivot
explore-outliers /p/$P/explore?view=outliers
explore-duplicates /p/$P/explore?view=duplicates
explore-ips /p/$P/explore?view=ips
cluster /p/$P/cluster/$RULE
request /p/$P/req/$UID_
judgments /p/$P/judgments
judgments-candidates /p/$P/judgments?lens=candidates
coverage /p/$P/coverage
sandbox /p/$P/sandbox
search /p/$P/search?q=union"

echo "$pages" | while read -r name path; do
    [ -n "$name" ] || continue
    ms "$path" >/dev/null                      # warm-up
    i=1; list=""
    while [ "$i" -le "$N" ]; do list="$list $(ms "$path")"; i=$((i + 1)); done
    set -- $list
    min=999999; med=""
    for v in $list; do [ "$v" -lt "$min" ] && min=$v; done
    med=$(printf '%s\n' $list | sort -n | awk '{a[NR]=$1} END {print a[int((NR + 1) / 2)]}')
    before=""
    if [ -n "$COMPARE" ]; then
        before=$(awk -F, -v n="$name" 'NR > 1 && $1 == n {print $2}' "$COMPARE")
        [ -n "$before" ] && before="before_ms=${before} speedup=$(awk -v b="$before" -v m="$min" 'BEGIN {printf "%.1f", (m > 0) ? b / m : 0}')"
    fi
    printf '%-22s min_ms=%-7s median_ms=%-7s %s\n' "$name" "$min" "$med" "$before"
    [ -n "$SAVE" ] && echo "$name,$min,$med" >> "$SAVE.tmp"
done
[ -n "$SAVE" ] && { echo "page,min_ms,median_ms" > "$SAVE"; cat "$SAVE.tmp" >> "$SAVE"; rm -f "$SAVE.tmp"; echo "saved: $SAVE"; }
