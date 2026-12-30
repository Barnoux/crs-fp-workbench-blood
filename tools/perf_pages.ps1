# Page timings for a running workbench (default http://127.0.0.1:8000).
#
# Measures the analysis pages end to end (SQL + analysis + rendering), the
# way a browser loads them: one warm-up request, then the fastest and the
# median of -Samples timed requests per page.
#
# Start the app first (from a scratch copy of the database, since the app
# writes to the database in its working directory):
#     blood run --release
# then:
#     powershell -File tools/perf_pages.ps1                       # print the table
#     powershell -File tools/perf_pages.ps1 -Save before.csv      # keep a baseline
#     powershell -File tools/perf_pages.ps1 -Compare before.csv   # show the delta
#
# Pages are served by project id (-Project, default 1); the cluster rule and
# the request id are taken from the project's own pages, so any project works.
param(
    [string]$Base = "http://127.0.0.1:8000",
    [int]$Project = 1,
    [int]$Samples = 5,
    [string]$Save = "",
    [string]$Compare = ""
)
$ErrorActionPreference = "Stop"

function Get-Body([string]$Path) {
    (curl.exe -s "$Base$Path") -join "`n"
}
function Get-Ms([string]$Path) {
    [double](curl.exe -s -o NUL -w "%{time_total}" "$Base$Path") * 1000.0
}

$p = $Project
$worklist = Get-Body "/p/$p`?lens=rules"
$rule = [regex]::Match($worklist, "/p/$p/cluster/(\d+)").Groups[1].Value
$requests = Get-Body "/p/$p/explore?view=requests&score=5"
$uid = [regex]::Match($requests, "/p/$p/req/([A-Za-z0-9_-]+)").Groups[1].Value
if (-not $rule -or -not $uid) { throw "No cluster link or request link found for project $p at $Base" }

$pages = [ordered]@{
    "home"                  = "/"
    "worklist-rules"        = "/p/$p`?lens=rules"
    "worklist-endpoints"    = "/p/$p`?lens=endpoints"
    "overview"              = "/p/$p/overview"
    "explore-requests"      = "/p/$p/explore?view=requests"
    "explore-pivot"         = "/p/$p/explore?view=pivot"
    "explore-outliers"      = "/p/$p/explore?view=outliers"
    "explore-duplicates"    = "/p/$p/explore?view=duplicates"
    "explore-ips"           = "/p/$p/explore?view=ips"
    "cluster"               = "/p/$p/cluster/$rule"
    "request"               = "/p/$p/req/$uid"
    "judgments"             = "/p/$p/judgments"
    "judgments-candidates"  = "/p/$p/judgments?lens=candidates"
    "coverage"              = "/p/$p/coverage"
    "sandbox"               = "/p/$p/sandbox"
    "search"                = "/p/$p/search?q=union"
}

$before = @{}
if ($Compare) {
    Import-Csv $Compare | ForEach-Object { $before[$_.page] = [double]$_.min_ms }
}

$rows = foreach ($name in $pages.Keys) {
    $path = $pages[$name]
    $null = Get-Ms $path                       # warm-up
    $timed = 1..$Samples | ForEach-Object { Get-Ms $path } | Sort-Object
    $min = $timed[0]
    $median = $timed[[int][math]::Floor(($timed.Count - 1) / 2)]
    $row = [ordered]@{ page = $name; min_ms = [math]::Round($min); median_ms = [math]::Round($median) }
    if ($Compare) {
        $old = $before[$name]
        $row["before_ms"] = [math]::Round($old)
        $row["speedup"] = if ($min -gt 0) { [math]::Round($old / $min, 1) } else { 0 }
    }
    [pscustomobject]$row
}
$rows | Format-Table -AutoSize
if ($Save) { $rows | Export-Csv -NoTypeInformation -Path $Save; "saved: $Save" }
