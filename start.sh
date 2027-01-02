#!/bin/sh
# THREATX supervisor start script (Linux / macOS / Docker ENTRYPOINT)
#
# Usage:
#   ./start.sh                       run in the foreground (Ctrl-C to stop)
#   nohup ./start.sh >threatx.log 2>&1 &   run persistently in the background
#   ./start.sh -addr :9000           extra arguments are passed through to threatx as-is
#
# It does exactly one thing: run threatx and, once the process exits, decide by exit code whether to relaunch it.
#
#   0      user stopped normally  -> exit the loop
#   other  crash               -> rerun after backoff (1→2→4... up to 60 seconds)
set -u

cd "$(dirname "$0")" || exit 1

BIN=./threatx
[ -x "$BIN" ] || { echo "[threatx] executable $BIN not found" >&2; exit 1; }

MAX_DELAY=60

# Persist the capture-proxy MITM CA into the container trust store and every
# installed Python certifi bundle (camoufox-playwright-mcp venvs) so browser MCP
# TLS verification never fails behind the recording proxy (:8788). Idempotent.
install_mitm_ca() {
	CA=/app/data/traffic/_ca/mitmproxy-ca-cert.pem
	[ -f "$CA" ] || return 0
	if [ -d /usr/local/share/ca-certificates ] && command -v update-ca-certificates >/dev/null 2>&1; then
		DST=/usr/local/share/ca-certificates/threatx-mitmproxy.crt
		if [ ! -f "$DST" ] || ! cmp -s "$CA" "$DST"; then
			cp "$CA" "$DST" 2>/dev/null && update-ca-certificates >/dev/null 2>&1 || true
		fi
	fi
	for bundle in $(find / -path '*/certifi/cacert.pem' -type f 2>/dev/null); do
		if ! grep -q 'THREATX capture-proxy MITM CA' "$bundle" 2>/dev/null; then
			{
				printf '\n# THREATX capture-proxy MITM CA\n'
				cat "$CA"
			} >>"$bundle" 2>/dev/null || true
		fi
	done
	return 0
}
install_mitm_ca

child=0
stopping=0

# Forward stop signals to threatx itself.
#
# Under Docker this is required: docker stop sends SIGTERM only to PID 1 (this script),
# never to the child. Without forwarding, threatx never sees the signal and cannot shut down gracefully; after 10 seconds it gets
# hard-killed by SIGKILL and any running task is cut off mid-flight.
forward() {
	stopping=1
	if [ "$child" -ne 0 ]; then
		kill -TERM "$child" 2>/dev/null || true
	fi
}
trap forward INT TERM

delay=1
while :; do
	"$BIN" "$@" &
	child=$!

	# A signal interrupts wait and makes it return >128. At that point the child is still shutting down gracefully;
	# wait must be called once more to get its real exit code.
	wait "$child"
	code=$?
	if [ "$code" -gt 128 ]; then
		wait "$child"
		code=$?
	fi
	child=0

	if [ "$stopping" -eq 1 ]; then
		echo "[threatx] stopped"
		exit 0
	fi

	case "$code" in
		0)
			echo "[threatx] exited normally"
			exit 0
			;;
		*)
			echo "[threatx] abnormal exit (code=$code), restarting in ${delay}s" >&2
			sleep "$delay"
			delay=$((delay * 2))
			[ "$delay" -gt "$MAX_DELAY" ] && delay=$MAX_DELAY
			;;
	esac
done
