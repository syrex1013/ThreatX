#!/bin/sh
# mullvad-proxy sidecar entrypoint: runs wireproxy and restarts it when the
# config file content changes (the panel rewrites wireproxy.conf to switch
# relays; a sha256 change triggers a restart within a couple of seconds).
set -u
CONF=/etc/wireproxy/wireproxy.conf
last=""
while true; do
  if [ -f "$CONF" ]; then
    cur=$(sha256sum "$CONF" 2>/dev/null | cut -d' ' -f1)
  else
    cur=""
  fi
  if [ -n "$cur" ] && [ "$cur" != "$last" ]; then
    last="$cur"
    /usr/local/bin/wireproxy -c "$CONF" &
    pid=$!
    echo "[mullvad-proxy] wireproxy started (pid $pid, config $cur)"
    while [ -f "$CONF" ]; do
      now=$(sha256sum "$CONF" 2>/dev/null | cut -d' ' -f1)
      if [ "$now" != "$last" ]; then
        echo "[mullvad-proxy] config changed, restarting wireproxy"
        kill "$pid" 2>/dev/null
        wait "$pid" 2>/dev/null
        break
      fi
      if ! kill -0 "$pid" 2>/dev/null; then
        echo "[mullvad-proxy] wireproxy exited, will restart"
        break
      fi
      sleep 2
    done
  fi
  sleep 1
done
