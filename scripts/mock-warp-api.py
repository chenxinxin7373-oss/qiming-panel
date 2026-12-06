#!/usr/bin/env python3
"""Fake Cloudflare WARP registration API for scripts/e2e-warp.sh.

Listens on 127.0.0.1:<port> and answers POST /v0aNNN/reg with a
fixed account. The peer key and client_id are generated fresh on
every run (os.urandom) — no key material is hardcoded, and nothing
here is a real WARP account: the endpoint is 127.0.0.1:2408, where
nothing listens, so Xray can load the rendered wireguard outbound
but the tunnel can never establish. That is the point: the e2e
verifies registration -> outbound row -> routing -> live config
(`xray -test`), not a live Cloudflare tunnel, which needs real
network access and UDP egress.

Usage: mock-warp-api.py <port> <log-file> [endpoint-mode]
endpoint-mode is "object" (default: {"host","v4","v6"}) or "string"
(the shape the real Cloudflare API returns: "127.0.0.1:2408").
scripts/e2e-warp.sh runs both modes.
"""
import base64
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(sys.argv[1])
LOG = sys.argv[2]
ENDPOINT_MODE = sys.argv[3] if len(sys.argv) > 3 else "object"

PEER_KEY = base64.b64encode(os.urandom(32)).decode()
CLIENT_ID = base64.b64encode(bytes([35, 74, 190]) + os.urandom(5)).decode()


def log_request(method, path, body):
    with open(LOG, "a") as f:
        f.write(json.dumps({"method": method, "path": path, "body": body}) + "\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            body = json.loads(raw or b"{}")
        except json.JSONDecodeError:
            body = {}
        log_request("POST", self.path, body)
        if not self.path.startswith("/v0a") or not self.path.endswith("/reg"):
            self.send_response(404)
            self.end_headers()
            return
        if not body.get("key") or not body.get("install_id"):
            self.send_response(400)
            self.end_headers()
            self.wfile.write(b'{"error":"key and install_id are required"}')
            return
        endpoint = "127.0.0.1:2408" if ENDPOINT_MODE == "string" else {
            "host": "127.0.0.1",
            "v4": "127.0.0.1:2408",
            "v6": "[::1]:2408",
        }
        resp = {
            "id": "mock-device-id",
            "type": "free",
            "account": {"id": "mock-account-id", "license": "", "type": "free"},
            "config": {
                "peers": [
                    {
                        "public_key": PEER_KEY,
                        "endpoint": endpoint,
                    }
                ],
                "interface": {
                    "addresses": {
                        "v4": "172.16.0.2",
                        "v6": "2606:4700:110:8949:fed8:2642:a640:c8e1",
                    }
                },
            },
            "client_id": CLIENT_ID,
        }
        data = json.dumps(resp).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
