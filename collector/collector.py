#!/usr/bin/env python3
"""教材用の「外部サーバー」役のスタブ。

公式発表（第三報 3-4）が「外部の特定のサーバーへ大容量の送信が行われていた」と
述べている構造を、ローカルの受信役として最小限に置いたもの。受け取った印を
メモリに記録し、GET /received で確認できるだけの小さな HTTP サーバー。
実在の外部サーバーやインターネット上の送信先ではない。
"""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

MAX_ITEMS = 200      # 覚えておく印の数の上限（古いものから捨てる）
MAX_LEN = 256        # 1件の長さの上限
RECEIVED = []


def remember(value):
    RECEIVED.append(value[:MAX_LEN])
    del RECEIVED[:-MAX_ITEMS]


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/collect":
            marker = parse_qs(parsed.query).get("m", [""])[0]
            remember(marker)
            self._send(200, {"status": "received", "marker": marker[:MAX_LEN]})
        elif parsed.path == "/received":
            self._send(200, {"lab": "lab-cmdi-local", "count": len(RECEIVED), "markers": RECEIVED})
        elif parsed.path in ("/health", "/"):
            self._send(200, {"status": "ok", "lab": "lab-cmdi-local", "role": "collector"})
        else:
            self._send(404, {"error": "not_found"})

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
        except ValueError:
            length = 0
        length = max(0, min(length, 65536))
        data = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        remember(data)
        self._send(200, {"status": "received", "bytes": len(data)})

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 9000), Handler).serve_forever()
