#!/bin/sh
# Start Gunicorn writing both logs to the directory shared with Elastic Agent, then generate traffic.
mkdir -p /var/log/gunicorn
gunicorn -k sync --bind 0.0.0.0:8000 \
  --access-logfile /var/log/gunicorn/access.log \
  --error-logfile /var/log/gunicorn/error.log \
  app:app &
sleep 3
exec python traffic.py
