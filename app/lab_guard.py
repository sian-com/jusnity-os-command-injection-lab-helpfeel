"""教材用の安全装置（演習で直す対象ではない）。

演習中にブラウザで開いた別のサイトから、このローカル環境へリクエストを送られる事故を減らす。
受付(gateway)の Nginx と同じ検査をアプリ側にも置き、gateway を通らない経路
（コンテナのIPアドレスへ直接届く環境など）でも同じように断る。
脆弱性の対策の代わりにはならず、安全を保証するものでもない。
"""
import json

ALLOWED_HOSTS = frozenset({"127.0.0.1", "localhost"})
BLOCKED_FETCH_SITES = frozenset({"cross-site", "same-site"})


class LabLocalOnly:
    """Host が 127.0.0.1 / localhost 以外、または別サイトのページ発のリクエストを 403 で断る ASGI ミドルウェア"""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        host = headers.get("host", "").strip().lower()
        hostname = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
        reason = None
        if hostname not in ALLOWED_HOSTS:
            reason = "forbidden_host"
        elif headers.get("sec-fetch-site", "").strip().lower() in BLOCKED_FETCH_SITES or headers.get("origin"):
            reason = "cross_site_request_blocked"
        if reason is None:
            await self.app(scope, receive, send)
            return
        body = json.dumps({"error": reason}).encode("utf-8")
        await send({"type": "http.response.start", "status": 403,
                    "headers": [(b"content-type", b"application/json"),
                                (b"content-length", str(len(body)).encode("ascii"))]})
        await send({"type": "http.response.body", "body": body})
