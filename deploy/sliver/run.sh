#!/bin/sh
# Sliver team-server sidecar: unpack assets + generate the operator config once,
# then run the multiplayer daemon on 31337. The operator config is written into
# the shared ./sliver host dir so the threatx container can dial the server.
set -eu
export SLIVER_ROOT_DIR=/data/root
mkdir -p "$SLIVER_ROOT_DIR"
cd /data
if [ ! -s /data/operator.cfg ]; then
  echo "[sliver] generating operator config"
  /opt/sliver-server operator --name threatx --lhost sliver --lport 31337 --permissions all --save /data/operator.cfg || true
fi
echo "[sliver] starting daemon on 0.0.0.0:31337"
exec /opt/sliver-server daemon --lhost 0.0.0.0 --lport 31337
