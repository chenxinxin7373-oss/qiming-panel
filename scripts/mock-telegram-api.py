#!/usr/bin/env python3
"""Fake Telegram Bot API for scripts/e2e-telegram.sh.

Listens on 127.0.0.1:<port> and implements the three methods the
panel uses: getMe, sendMessage, getUpdates. It accepts any token.
sendMessage calls are appended to <log-file> as JSON lines so the
script can assert what the bot sent. getUpdates serves one canned
/status update from admin chat 111111 on the first call (offset
<= 1) and an empty list afterwards, so the poller loop can be
observed end to end without a real token or real Telegram.

Usage: mock-telegram-api.py <port> <log-file>
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

PORT = int(sys.argv[1])
LOG = sys.argv[2]


def log_sent(chat_id, text):
    with open(LOG, "a") as f:
        f.write(json.dumps({"chat_id": chat_id, "text": text}, ensure_ascii=False) + "\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _ok(self, result):
        data = json.dumps({"ok": True, "result": result}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        parts = [p for p in self.path.split("/") if p]
        if len(parts) != 2 or not parts[0].startswith("bot"):
            self.send_response(404)
            self.end_headers()
            return
        method = parts[1]
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        form = parse_qs(raw.decode(errors="replace"))
        if method == "getMe":
            self._ok({"id": 999, "is_bot": True, "first_name": "Qiming", "username": "qiming_test_bot"})
        elif method == "sendMessage":
            chat_id = int(form.get("chat_id", ["0"])[0] or 0)
            text = form.get("text", [""])[0]
            log_sent(chat_id, text)
            self._ok({"message_id": 1, "chat": {"id": chat_id}, "text": text})
        elif method == "getUpdates":
            offset = int(form.get("offset", ["0"])[0] or 0)
            if offset <= 1:
                self._ok(
                    [
                        {
                            "update_id": 1,
                            "message": {
                                "message_id": 1,
                                "chat": {"id": 111111, "type": "private"},
                                "text": "/status",
                            },
                        }
                    ]
                )
            else:
                self._ok([])
        else:
            self.send_response(404)
            self.end_headers()


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
