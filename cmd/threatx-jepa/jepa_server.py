#!/usr/bin/env python3
"""Loopback-only, answer-only JEPA world-model sidecar for THREATX.

Endpoint:
  POST /predict  {"snapshot": {...}} -> {"model_version": "...", "hints": [...]}
  GET  /health   -> {"status": "ok", "model_version": "..."}

The model is advisory only. When PyTorch is unavailable the script falls back
to a deterministic heuristic stub so the sidecar stays runnable without a GPU.
"""

import argparse
import json
import socketserver
import sys
from http.server import BaseHTTPRequestHandler

MODEL_VERSION = "jepa-heuristic-stub-v1"


def is_loopback(host: str) -> bool:
    host = (host or "").strip().lower().strip("[]")
    if host in ("localhost", "::1"):
        return True
    if host.startswith("127."):
        return True
    return False


class HeuristicModel:
    """Deterministic advisory stub; optionally loads a PyTorch module."""

    def __init__(self, model_path: str = ""):
        self.version = MODEL_VERSION
        self.torch = None
        self.module = None
        try:
            import torch  # type: ignore
            self.torch = torch
            self.version = getattr(torch, "__version__", "torch") + ":heuristic"
            if model_path:
                self.module = torch.load(model_path, map_location="cpu")
                self.version = "torch:" + self.version
        except Exception:
            self.torch = None

    def predict(self, snapshot: dict) -> dict:
        hints = []
        goal = str(snapshot.get("goal") or "")
        intent = str(snapshot.get("intent") or "")
        failed = snapshot.get("failed_angles") or []
        question = str(snapshot.get("question") or "")
        if failed:
            hints.append({
                "kind": "avoid_dead_end",
                "text": "Avoid repeating previously failed angles: " + "; ".join(str(x)[:120] for x in failed[:3]),
                "confidence": 0.5,
            })
        if goal and not intent:
            hints.append({
                "kind": "goal_focus",
                "text": "Focus next steps on the task goal: " + goal[:160],
                "confidence": 0.4,
            })
        if question:
            hints.append({
                "kind": "question",
                "text": "Model is advisory-only; answer from observed evidence, not the hint: " + question[:160],
                "confidence": 0.3,
            })
        return {"model_version": self.version, "hints": hints[:12]}


MODEL = HeuristicModel()


class Handler(BaseHTTPRequestHandler):
    server_version = "threatx-jepa/1"

    def _send(self, code: int, payload: dict):
        data = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/health":
            self._send(200, {"status": "ok", "model_version": MODEL.version, "advisory_only": True})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/predict":
            self._send(404, {"error": "not found"})
            return
        try:
            length = int(self.headers.get("Content-Length") or "0")
            if length <= 0 or length > 256 * 1024:
                self._send(400, {"error": "invalid body size"})
                return
            raw = self.rfile.read(length)
            req = json.loads(raw.decode("utf-8"))
            snapshot = req.get("snapshot") or {}
            if not isinstance(snapshot, dict):
                raise ValueError("snapshot must be an object")
            self._send(200, MODEL.predict(snapshot))
        except Exception as exc:  # noqa: BLE001
            self._send(400, {"error": str(exc)[:300]})

    def log_message(self, fmt, *args):
        sys.stderr.write("[threatx-jepa] " + (fmt % args) + "\n")


class LoopbackTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--listen", default="127.0.0.1:8765")
    parser.add_argument("--model", default="")
    args = parser.parse_args()
    host, _, port = args.listen.partition(":")
    if not host or not port.isdigit():
        raise SystemExit("invalid --listen, expected host:port")
    if not is_loopback(host):
        raise SystemExit("refusing non-loopback bind: " + host)
    global MODEL
    MODEL = HeuristicModel(args.model)
    with LoopbackTCPServer((host, int(port)), Handler) as srv:
        sys.stderr.write(f"[threatx-jepa] listening on http://{host}:{port} model={MODEL.version}\n")
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
