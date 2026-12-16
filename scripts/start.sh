#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
.venv/bin/python -m uvicorn app.main:app --app-dir backend --port 18082 --no-access-log &
pid=$!
trap 'kill "$pid"' EXIT
npm --prefix frontend run dev
