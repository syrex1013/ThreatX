#!/bin/bash
# Start ARTEX host-side HTTP MCP services (bridges for sandbox=required).
# pentest-tools :8810 (custom FastMCP) | rea :8811 | browser :8812 (supergateway streamableHttp)
set -u
cd "$(dirname "$0")"
mkdir -p logs pids

start() { # name, logfile, cmd...
  local name="$1"; shift
  local log="$1"; shift
  if [ -f "pids/$name.pid" ] && kill -0 "$(cat "pids/$name.pid")" 2>/dev/null; then
    echo "$name already running (pid $(cat "pids/$name.pid"))"
    return 0
  fi
  nohup "$@" > "logs/$log" 2>&1 &
  echo $! > "pids/$name.pid"
  echo "$name started pid $! log logs/$log"
}

start pentest-tools pentest-tools.log python3 pentest-tools/server.py
start rea rea.log npx -y supergateway --stdio "npx -y rea-agents@6.4.0 mcp" --outputTransport streamableHttp --host 127.0.0.1 --port 8811
start browser browser.log npx -y supergateway --stdio "npx -y @playwright/mcp@latest --isolated --browser chromium" --outputTransport streamableHttp --stateful --host 127.0.0.1 --port 8812
echo "ports: 8810 pentest-tools, 8811 rea, 8812 browser (all 127.0.0.1, reachable from ARTEX container via host.docker.internal)"
