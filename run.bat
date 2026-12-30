@echo off
rem CRS FP Workbench (Blood): check, then serve on http://127.0.0.1:8000.
rem Run from the repository root (static assets and demo logs resolve
rem relative to the working directory).
setlocal
where blood.exe >nul 2>nul
if errorlevel 1 (
    echo Error: blood.exe not on PATH. Install the Blood toolchain first.
    exit /b 1
)
blood check
if errorlevel 1 exit /b 1
rem --release: the debug build serves every page 1.3-1.6x slower (tools/perf_pages.ps1).
blood run --release
