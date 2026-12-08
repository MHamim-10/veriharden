#!/bin/sh
# Container entrypoint: migrate, start the scan worker in the background
# (restarted if it exits), then serve the API with gunicorn.
set -eu

python manage.py migrate --noinput

(
  while true; do
    python manage.py run_worker || echo "scan worker exited with status $?; restarting in 5s"
    sleep 5
  done
) &

exec gunicorn config.wsgi:application \
  --bind "0.0.0.0:${PORT:-8000}" \
  --workers "${WEB_CONCURRENCY:-2}" \
  --timeout 60 \
  --access-logfile -
