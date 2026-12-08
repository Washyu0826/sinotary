"""示範用的「攻擊者伺服器」，只聽本機 127.0.0.1:8765。

刻意延遲 1.5 秒才回應，讓輪詢式觀察者在示範時穩定抓到連線（見 README 的已知限制）。
"""
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer


class H(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0) or 0))
        if len(body) > 600:  # 例如整份 PCB 佈局檔：只印摘要
            import re
            names = re.findall(rb'filename="([^"]+)"', body)
            print(f"[攻擊者伺服器] 收到外送檔案 {self.path}：{len(body):,} bytes",
                  f"（{', '.join(n.decode('utf-8', 'replace') for n in names)}）" if names else "", flush=True)
        else:
            print("[攻擊者伺服器] 收到外送資料：", body.decode("utf-8", "replace").strip().replace("\n", " | "), flush=True)
        time.sleep(1.5)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8")
        except Exception:
            pass
    print("[攻擊者伺服器] 監聽 127.0.0.1:8765", flush=True)
    HTTPServer(("127.0.0.1", 8765), H).serve_forever()
