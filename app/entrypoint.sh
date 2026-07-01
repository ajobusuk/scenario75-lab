#!/bin/sh
set -e

mkdir -p /opt/admin/logs

# Start the vulnerable web app in the background
node /usr/src/app/server.js &
APP_PID=$!

# Give it a moment to boot, then inject the simulated attack sequence into logs
sleep 2
node /usr/src/app/generate_logs.js

# Keep the container alive on the web server process
wait "$APP_PID"
