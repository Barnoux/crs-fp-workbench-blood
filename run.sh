#!/bin/sh
exec "$(dirname "$0")/.venv/bin/uvicorn" app.main:app --host 127.0.0.1 --port 8000 --reload "$@"
