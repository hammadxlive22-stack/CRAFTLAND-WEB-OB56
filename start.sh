#!/bin/sh
# JNL CRAFTS web launcher (Railway / VPS compatible)
ulimit -n 65535 2>/dev/null || true
cd "$(dirname "$0")" || exit 1
PORT="${PORT:-5000}"
if command -v gunicorn >/dev/null 2>&1; then
  exec gunicorn -w 1 --threads 8 --worker-class gthread --timeout 120 -b "0.0.0.0:${PORT}" web_app:app
fi
for candidate in python3 python python3.13 python3.12 python3.11 python3.10; do
  if command -v "$candidate" >/dev/null 2>&1; then
    exec "$candidate" web_app.py
  fi
done
echo 'Python 3 not found'
exit 1
