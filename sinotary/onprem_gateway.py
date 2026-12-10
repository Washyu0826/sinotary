"""地端模型閘道：放在公司 GPU 伺服器上（demo 用 AMD AUP Learning Cloud），擋在 Lemonade／Ollama 前面。

做兩件事：
  1. 原樣轉送 Anthropic Messages API 請求給本機的推論伺服器（Lemonade、Ollama、llama.cpp 都支援這個格式）。
  2. 在每個回應標頭附上「硬體自述」：GPU 型號、ROCm 版本、模型名稱、收到的請求雜湊、時間，
     並用閘道自己的金鑰簽章。工程師電腦上的 SiNotary 代理會驗章並寫進證據鏈。

誠實的邊界：這是伺服器「自己說」的，簽章只能證明「這把金鑰的持有者這樣說」，不是硬體證明。
要升級成硬體證明，可以把閘道放進 AMD SEV-SNP 機密虛擬機，用 attestation report 綁定這把金鑰（未來方向）。

用法（在 GPU 伺服器上）：
  sinotary onprem-gateway --backend http://127.0.0.1:8000 --port 8001 --model Qwen3-Coder-30B-A3B-Instruct-GGUF
啟動時會印出閘道公鑰，把它設成工程師電腦上的 SINOTARY_ONPREM_PUBKEY（釘選）。
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers",
       "transfer-encoding", "upgrade", "host", "content-length", "accept-encoding"}


def _run(cmd: list[str]) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=15).stdout
    except Exception:
        return ""


def hardware_info(simulated: bool = False, runtime: str | None = None) -> dict:
    if simulated:
        sim = {"gpu": "SIMULATED（模擬地端端點，非真實 GPU）", "rocm": None, "host": socket.gethostname(),
               "simulated": True}
        return {**sim, "runtime": runtime} if runtime else sim
    gpu, vram, rocm = None, None, None
    if shutil.which("rocm-smi"):
        out = _run(["rocm-smi", "--showproductname", "--showmeminfo", "vram", "--json"])
        try:
            data = json.loads(out)
            card = next(iter(v for k, v in data.items() if k.startswith("card")), {})
            gpu = card.get("Card Series") or card.get("Card SKU") or card.get("Card model")
            vt = card.get("VRAM Total Memory (B)")
            vram = f"{int(vt) / 2**30:.0f} GB" if vt else None
        except (ValueError, StopIteration, TypeError):
            pass
    if not gpu and shutil.which("rocminfo"):
        for line in _run(["rocminfo"]).splitlines():
            if "Marketing Name" in line and "CPU" not in line:
                gpu = line.split(":", 1)[1].strip()
                if gpu and "Processor" not in gpu:
                    break
    import glob
    for p in ["/opt/rocm/.info/version", "/opt/rocm/.info/version-dev", *sorted(glob.glob("/opt/rocm-*/.info/version"))]:
        try:
            rocm = Path(p).read_text().strip()
            break
        except OSError:
            continue
    if not rocm and shutil.which("amd-smi"):
        # 容器常沒有 /opt/rocm 版本檔；amd-smi version 會印「ROCm version: x.y.z」
        for part in _run(["amd-smi", "version"]).replace("|", "\n").splitlines():
            if "ROCm version" in part and ":" in part:
                rocm = part.split(":", 1)[1].strip() or None
                break
    info = {"gpu": gpu or "unknown", "vram": vram, "rocm": rocm, "host": socket.gethostname(),
            "os": platform.platform(), "simulated": False}
    if runtime:
        info["runtime"] = runtime  # 推論引擎（管理者自填，同樣只是伺服器自述）
    return info


class Gateway(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port: int, backend: str, model: str | None, simulated: bool, key_path: Path,
                 bind: str = "0.0.0.0", runtime: str | None = None):
        super().__init__((bind, port), Handler)
        from .signer import SoftwareEcdsaSigner
        self.backend = backend.rstrip("/")
        self.model = model
        self.hw = hardware_info(simulated, runtime)
        self.signer = SoftwareEcdsaSigner(key_path)
        self.count = 0

    def attest(self, extra: dict) -> dict:
        claims = {**self.hw, "model": extra.pop("model", None) or self.model, "backend": self.backend.split("//")[-1],
                  "ts": time.time(), **extra}
        b64 = base64.b64encode(json.dumps(claims, ensure_ascii=False, sort_keys=True).encode()).decode()
        return {"x-sinotary-attest": b64, "x-sinotary-attest-sig": self.signer.sign(b64),
                "x-sinotary-attest-alg": self.signer.alg, "x-sinotary-attest-pub": self.signer.public_b64()}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "SiNotaryOnpremGateway/1"

    def log_message(self, fmt, *args):
        sys.stderr.write("[gateway] " + fmt % args + "\n")

    def _json(self, code: int, obj: dict, extra: dict | None = None):
        b = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("content-length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def _path(self) -> str:
        # JupyterHub 的埠轉發可能把 /user/<name>/proxy/<port>/ 前綴留著，統一去掉
        p = self.path
        i = p.find("/v1/")
        if i > 0:
            return p[i:]
        i = p.find("/sinotary/")
        return p[i:] if i > 0 else p

    def do_GET(self):
        p = self._path()
        if p.startswith("/sinotary/attest"):
            h = self.server.attest({"request_sha256": None})
            claims = json.loads(base64.b64decode(h["x-sinotary-attest"]))
            return self._json(200, {"claims": claims, "pub": h["x-sinotary-attest-pub"],
                                    "alg": h["x-sinotary-attest-alg"], "served": self.server.count})
        self._proxy(b"", p)

    def do_POST(self):
        n = int(self.headers.get("content-length") or 0)
        self._proxy(self.rfile.read(n) if n else b"", self._path())

    def _proxy(self, body: bytes, path: str):
        srv = self.server
        req_sha = hashlib.sha256(body).hexdigest() if body else None
        model = None
        if body and srv.model:
            try:
                obj = json.loads(body)
                obj["model"] = srv.model
                body = json.dumps(obj, ensure_ascii=False).encode()
                model = srv.model
            except ValueError:
                pass
        headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP | {"authorization", "cookie"}}
        headers["accept-encoding"] = "identity"
        req = urllib.request.Request(srv.backend + path, data=body if self.command == "POST" else None,
                                     headers=headers, method=self.command)
        try:
            resp = urllib.request.urlopen(req, timeout=600)
        except urllib.error.HTTPError as e:
            resp = e
        except Exception as e:
            return self._json(502, {"type": "error", "error": {"type": "onprem_backend_unreachable",
                                                               "message": repr(e)[:300]}})
        srv.count += 1
        att = srv.attest({"request_sha256": req_sha, "model": model, "seq": srv.count})
        status = getattr(resp, "status", None) or resp.code
        self.send_response(status)
        for k, v in resp.headers.items():
            if k.lower() not in HOP | {"content-encoding"}:
                self.send_header(k, v)
        for k, v in att.items():
            self.send_header(k, v)
        if "text/event-stream" in resp.headers.get("content-type", ""):
            self.send_header("transfer-encoding", "chunked")
            self.end_headers()
            while True:
                chunk = resp.read1(65536) if hasattr(resp, "read1") else resp.read(65536)
                if not chunk:
                    break
                self.wfile.write(b"%x\r\n%s\r\n" % (len(chunk), chunk))
                self.wfile.flush()
            self.wfile.write(b"0\r\n\r\n")
        else:
            data = resp.read()
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)


def serve(port: int, backend: str, model: str | None, simulated: bool = False, key: str | None = None,
          bind: str = "0.0.0.0", duration: float | None = None, runtime: str | None = None) -> None:
    key_path = Path(key or Path.home() / ".sinotary-gateway" / "gateway_key.pem")
    key_path.parent.mkdir(parents=True, exist_ok=True)
    gw = Gateway(port, backend, model, simulated, key_path, bind, runtime)
    print(f"SiNotary 地端閘道：{bind}:{port} → {backend}")
    print(f"  硬體：{gw.hw.get('gpu')}  VRAM {gw.hw.get('vram')}  ROCm {gw.hw.get('rocm') or '（偵測不到）'}"
          + (f"  推論引擎 {runtime}" if runtime else ""))
    print(f"  模型：{model or '（照 client 指定）'}")
    print(f"  閘道公鑰（設成工程師電腦的 SINOTARY_ONPREM_PUBKEY）：{gw.signer.public_b64()}")
    sys.stdout.flush()
    if duration:
        import threading
        threading.Timer(duration, gw.shutdown).start()
    try:
        gw.serve_forever()
    except KeyboardInterrupt:
        pass
