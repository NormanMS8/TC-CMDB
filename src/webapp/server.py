"""TC-CMDB 關聯查詢網頁伺服器（只用 Python 標準庫，不需額外安裝套件）。

用法：
    python src/webapp/server.py                 # http://127.0.0.1:8765
    python src/webapp/server.py --port 9000 --open
    python src/webapp/server.py --host 0.0.0.0  # 開放給內網其他電腦（請自行評估）
    python src/webapp/server.py --host 0.0.0.0 --allowed-host cmdb.example.local

API：
    GET /api/search?q=<查詢>[&host=<候選主機>]   彙整查詢
    GET /api/deep?q=<查詢>                       全文掃描兩個資料庫
    GET /api/health                              連線檢查（只回 ok: true/false）

安全設計：
    - 只接受 GET / HEAD；只服務 static/ 目錄內的檔案
    - 檢查 Host 標頭，只接受本機名稱與本機 IP（防 DNS rebinding）
    - 錯誤回應不帶內部細節，細節只寫在伺服器的 console
    - 同時查詢數有上限；全文掃描一次只跑一個
    - 回應帶 CSP、X-Frame-Options、Referrer-Policy 等標頭
"""
from __future__ import annotations

import argparse
import json
import mimetypes
import socket
import sys
import threading
import traceback
import uuid
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from webapp import engine  # noqa: E402

STATIC = HERE / "static"
MAX_URL_LEN = 2048

SEARCH_SLOTS = threading.BoundedSemaphore(6)   # 同時進行的彙整查詢
DEEP_SLOT = threading.BoundedSemaphore(1)      # 全文掃描很重，一次一個


def local_hostnames(extra=()) -> set[str]:
    """本機可接受的 Host 名稱：localhost、電腦名稱、本機所有 IP，加上 --allowed-host。"""
    names = {"localhost", "127.0.0.1", "::1"}
    hn = socket.gethostname()
    for n in (hn, socket.getfqdn()):
        if n:
            names.add(n.lower())
    try:
        for info in socket.getaddrinfo(hn, None):
            names.add(info[4][0].lower())
    except OSError:
        pass
    names.update(h.lower() for h in extra)
    return names


def host_only(header: str | None) -> str:
    h = (header or "").strip().lower()
    if h.startswith("["):                     # [::1]:8765
        return h[1:h.find("]")] if "]" in h else h
    return h.rsplit(":", 1)[0] if h.count(":") == 1 else h


class Handler(BaseHTTPRequestHandler):
    server_version = "TC-CMDB"
    sys_version = ""
    allowed_hosts: set[str] = set()

    def log_message(self, fmt, *args):
        sys.stderr.write("[%s] %s %s\n" % (self.log_date_time_string(), self.client_address[0], fmt % args))

    def _send(self, code: int, body: bytes, ctype: str, head_only: bool = False):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                         "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
        self.end_headers()
        if not head_only:
            self.wfile.write(body)

    def _json(self, code: int, obj, head_only: bool = False):
        self._send(code, json.dumps(obj, ensure_ascii=False, default=str).encode("utf-8"),
                   "application/json; charset=utf-8", head_only)

    def do_HEAD(self):
        self._dispatch(head_only=True)

    def do_GET(self):
        self._dispatch(head_only=False)

    def _dispatch(self, head_only: bool):
        if len(self.path) > MAX_URL_LEN:
            return self._json(414, {"error": "網址太長"}, head_only)
        if host_only(self.headers.get("Host")) not in self.allowed_hosts:
            return self._json(403, {"error": "不接受這個主機名稱"}, head_only)
        url = urlparse(self.path)
        try:
            qs = {k: v[0] for k, v in parse_qs(url.query, max_num_fields=10).items()}
        except ValueError:
            return self._json(400, {"error": "查詢參數格式錯誤"}, head_only)
        try:
            if url.path == "/api/search":
                if not SEARCH_SLOTS.acquire(timeout=10):
                    return self._json(429, {"error": "查詢太多，請稍後再試"}, head_only)
                try:
                    return self._json(200, engine.search(qs.get("q", ""), qs.get("host") or None), head_only)
                finally:
                    SEARCH_SLOTS.release()
            if url.path == "/api/deep":
                if not DEEP_SLOT.acquire(blocking=False):
                    return self._json(429, {"error": "已有全文掃描在進行，請稍後再試"}, head_only)
                try:
                    return self._json(200, engine.deep_scan(qs.get("q", "")), head_only)
                finally:
                    DEEP_SLOT.release()
            if url.path == "/api/health":
                return self._json(200, {"ok": self._db_ok()}, head_only)
            return self._static(url.path, head_only)
        except ValueError as e:      # 輸入驗證錯誤：訊息由程式產生，可直接回給使用者
            return self._json(400, {"error": str(e)}, head_only)
        except Exception:            # noqa: BLE001  其他錯誤：細節只記在 console
            ref = uuid.uuid4().hex[:8]
            sys.stderr.write(f"[error {ref}] {self.path}\n")
            traceback.print_exc()
            return self._json(500, {"error": f"伺服器內部錯誤（代碼 {ref}），請聯絡管理者"}, head_only)

    @staticmethod
    def _db_ok() -> bool:
        db = engine.Db()
        try:
            return all(cn is not None for cn in db.conns.values()) and bool(db.q("select 1 ok"))
        except Exception:  # noqa: BLE001
            return False
        finally:
            db.close()

    def _static(self, path: str, head_only: bool):
        rel = "index.html" if path in ("/", "") else path.lstrip("/")
        f = (STATIC / rel).resolve()
        if STATIC.resolve() not in f.parents or not f.is_file():
            return self._send(404, b"not found", "text/plain; charset=utf-8", head_only)
        ctype = mimetypes.guess_type(f.name)[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/javascript",):
            ctype += "; charset=utf-8"
        return self._send(200, f.read_bytes(), ctype, head_only)


def main():
    ap = argparse.ArgumentParser(description="TC-CMDB 關聯查詢網頁")
    ap.add_argument("--host", default="127.0.0.1", help="綁定位址（預設只限本機）")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--allowed-host", action="append", default=[],
                    help="額外允許的 Host 名稱（例如 DNS 別名），可重複指定")
    ap.add_argument("--open", action="store_true", help="啟動後開啟瀏覽器")
    args = ap.parse_args()

    conf = engine.readonly_conf()
    if conf["_readonly"]:
        print("資料庫連線：唯讀帳號")
    else:
        print("警告：db_conf.json 沒有設定 readonly_username / readonly_password，網頁會用主帳號連線。",
              file=sys.stderr)
    Handler.allowed_hosts = local_hostnames(args.allowed_host)
    httpd = ThreadingHTTPServer((args.host, args.port), Handler)
    httpd.daemon_threads = True
    url = f"http://{'127.0.0.1' if args.host in ('0.0.0.0', '') else args.host}:{args.port}/"
    print(f"TC-CMDB 關聯查詢已啟動：{url}  （Ctrl+C 結束）")
    print("允許的 Host：" + ", ".join(sorted(Handler.allowed_hosts)))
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
