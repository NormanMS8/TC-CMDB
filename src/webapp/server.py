"""TC-CMDB 關聯查詢網頁伺服器（只用 Python 標準庫，不需額外安裝套件）。

用法：
    python src/webapp/server.py                 # http://127.0.0.1:8765
    python src/webapp/server.py --port 9000 --open
    python src/webapp/server.py --host 0.0.0.0  # 開放給內網其他電腦（請自行評估）

API：
    GET /api/search?q=<查詢>[&host=<候選主機>]   彙整查詢
    GET /api/deep?q=<查詢>                       全文掃描兩個資料庫
    GET /api/health                              連線檢查
"""
from __future__ import annotations

import argparse
import json
import mimetypes
import sys
import traceback
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from webapp import engine  # noqa: E402

STATIC = HERE / "static"


class Handler(BaseHTTPRequestHandler):
    server_version = "TC-CMDB-Lookup/1.0"

    def log_message(self, fmt, *args):
        sys.stderr.write("[%s] %s\n" % (self.log_date_time_string(), fmt % args))

    def _send(self, code: int, body: bytes, ctype: str):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, obj):
        self._send(code, json.dumps(obj, ensure_ascii=False, default=str).encode("utf-8"),
                   "application/json; charset=utf-8")

    def do_GET(self):
        url = urlparse(self.path)
        qs = {k: v[0] for k, v in parse_qs(url.query).items()}
        try:
            if url.path == "/api/search":
                return self._json(200, engine.search(qs.get("q", ""), qs.get("host") or None))
            if url.path == "/api/deep":
                return self._json(200, engine.deep_scan(qs.get("q", "")))
            if url.path == "/api/health":
                db = engine.Db()
                try:
                    ok = {k: v is not None for k, v in db.conns.items()}
                    user = db.q("select suser_sname() u")[0]["u"]
                finally:
                    db.close()
                return self._json(200, {"ok": True, "databases": ok, "login": user})
            return self._static(url.path)
        except ValueError as e:
            return self._json(400, {"error": str(e)})
        except Exception as e:  # noqa: BLE001
            traceback.print_exc()
            return self._json(500, {"error": f"{type(e).__name__}: {e}"})

    def _static(self, path: str):
        rel = "index.html" if path in ("/", "") else path.lstrip("/")
        f = (STATIC / rel).resolve()
        if STATIC.resolve() not in f.parents or not f.is_file():
            return self._send(404, b"not found", "text/plain; charset=utf-8")
        ctype = mimetypes.guess_type(f.name)[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/javascript",):
            ctype += "; charset=utf-8"
        return self._send(200, f.read_bytes(), ctype)


def main():
    ap = argparse.ArgumentParser(description="TC-CMDB 關聯查詢網頁")
    ap.add_argument("--host", default="127.0.0.1", help="綁定位址（預設只限本機）")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--open", action="store_true", help="啟動後開啟瀏覽器")
    args = ap.parse_args()
    conf = engine.readonly_conf()
    if conf["_readonly"]:
        print(f"資料庫帳號：{conf['username']}（唯讀）")
    else:
        print("警告：db_conf.json 沒有設定 readonly_username / readonly_password，"
              f"網頁會用主帳號 {conf['username']} 連線。", file=sys.stderr)
    httpd = ThreadingHTTPServer((args.host, args.port), Handler)
    url = f"http://{'127.0.0.1' if args.host in ('0.0.0.0', '') else args.host}:{args.port}/"
    print(f"TC-CMDB 關聯查詢已啟動：{url}  （Ctrl+C 結束）")
    if args.open:
        webbrowser.open(url)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
