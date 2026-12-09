"""第三證人：模型 API 攔截代理（fail-closed）。

Claude Code 透過 ANTHROPIC_BASE_URL 把所有模型請求送到這裡，代理再轉送到真正的 API。
代理站在 agent 和模型之間，看得到「模型實際要求執行哪些工具（tool_use id／名稱／輸入）」
以及「agent 回報給模型的工具結果」。這是 agent 無法事後改寫的第三份紀錄：

  - 每個請求在轉送前先寫入 model.jsonl；寫不進去就回 502，不轉送（fail-closed）。
  - 串流回應的每個原始 chunk 先寫入旁路檔（sidecar）並 flush，才送回給 agent。
  - 回應結束後把解析出的 tool_use 清單和 sidecar 的 SHA-256 一起寫進雜湊鏈。

代理不保存 API 金鑰：x-api-key／authorization 只轉送，不落地。
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import budget, chain, routing
from . import eco as eco_mod
from . import policy as policy_mod
from .redact import redact, redact_text
from .paths import home_dir, project_state_dir

DEFAULT_PORT = 8788
DEFAULT_UPSTREAM = "https://api.anthropic.com"
PROJECT_HEADER = "x-sinotary-project"
HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers",
       "transfer-encoding", "upgrade", "host", "content-length", "accept-encoding", PROJECT_HEADER}
SECRET_HEADERS = {"x-api-key", "authorization", "cookie"}


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def summarize_request(body: dict) -> dict:
    """只留對帳需要的資訊：模型、最後一則訊息裡回報的工具結果、先前 assistant 要求過的 tool_use。"""
    msgs = body.get("messages") or []
    tool_results, prior_tool_uses = [], []
    for m in msgs:
        content = m.get("content")
        if not isinstance(content, list):
            continue
        for blk in content:
            if not isinstance(blk, dict):
                continue
            if m.get("role") == "assistant" and blk.get("type") == "tool_use":
                prior_tool_uses.append(blk.get("id"))
    last = msgs[-1] if msgs else {}
    if isinstance(last.get("content"), list):
        for blk in last["content"]:
            if isinstance(blk, dict) and blk.get("type") == "tool_result":
                c = blk.get("content")
                text = c if isinstance(c, str) else json.dumps(c, ensure_ascii=False, sort_keys=True)
                tool_results.append({"tool_use_id": blk.get("tool_use_id"), "is_error": bool(blk.get("is_error")),
                                     "content_sha256": _sha(text.encode("utf-8")),
                                     "preview": redact_text(text[:400])[0]})
    return {"model": body.get("model"), "stream": bool(body.get("stream")), "n_messages": len(msgs),
            "n_tools": len(body.get("tools") or []), "tool_results": tool_results,
            "prior_tool_use_ids": prior_tool_uses[-50:]}


class SSEParser:
    """把 Anthropic Messages 串流事件組回 tool_use 區塊。"""

    def __init__(self):
        self.buf = b""
        self.blocks: dict[int, dict] = {}
        self.message_id = None
        self.stop_reason = None
        self.usage: dict = {}
        self.text_chars = 0
        self.text = ""

    def text_preview(self) -> str:
        """模型這一輪說的話（遮罩後、最多 2000 字），用來比對 agent 的「回報」和實際變更。"""
        return redact_text(self.text[:2000])[0] if self.text else ""

    def feed(self, chunk: bytes) -> None:
        self.buf += chunk.replace(b"\r\n", b"\n")
        while b"\n\n" in self.buf:
            raw, self.buf = self.buf.split(b"\n\n", 1)
            data = b"\n".join(ln[5:].lstrip() for ln in raw.split(b"\n") if ln.startswith(b"data:"))
            if not data:
                continue
            try:
                self.event(json.loads(data))
            except ValueError:
                pass

    def event(self, ev: dict) -> None:
        t = ev.get("type")
        if t == "message_start":
            msg = ev.get("message", {})
            self.message_id = msg.get("id")
            self.usage.update(msg.get("usage") or {})
        elif t == "content_block_start":
            cb = ev.get("content_block", {})
            self.blocks[ev.get("index", 0)] = {"type": cb.get("type"), "id": cb.get("id"), "name": cb.get("name"),
                                               "partial": "", "input": cb.get("input")}
        elif t == "content_block_delta":
            d, b = ev.get("delta", {}), self.blocks.get(ev.get("index", 0))
            if b is None:
                return
            if d.get("type") == "input_json_delta":
                b["partial"] += d.get("partial_json", "")
            elif d.get("type") == "text_delta":
                self.text_chars += len(d.get("text", ""))
                if len(self.text) < 4000:
                    self.text += d.get("text", "")
        elif t == "message_delta":
            self.stop_reason = (ev.get("delta") or {}).get("stop_reason") or self.stop_reason
            self.usage.update(ev.get("usage") or {})

    def tool_uses(self) -> list[dict]:
        out = []
        for idx in sorted(self.blocks):
            b = self.blocks[idx]
            if b["type"] not in ("tool_use", "server_tool_use"):
                continue
            inp = b["input"] if b["input"] else {}
            if b["partial"]:
                try:
                    inp = json.loads(b["partial"])
                except ValueError:
                    inp = {"_unparsed": b["partial"][:2000]}
            out.append({"id": b["id"], "name": b["name"], "type": b["type"], "input": inp})
        return out


def tool_uses_from_json(msg: dict) -> list[dict]:
    return [{"id": c.get("id"), "name": c.get("name"), "type": c.get("type"), "input": c.get("input") or {}}
            for c in msg.get("content") or [] if isinstance(c, dict) and c.get("type") in ("tool_use", "server_tool_use")]


def _sse(ev: dict) -> bytes:
    return f"event: {ev['type']}\ndata: {json.dumps(ev, ensure_ascii=False)}\n\n".encode("utf-8")


class StreamRewriter:
    """以 SSE 事件為單位轉送；tool_use 區塊先扣住，整塊收齊、判斷過政策才放行或換成攔截說明。

    文字區塊照常即時串流，使用者體驗不變；只有 tool_use 會晚幾毫秒（等它的 JSON 參數收齊）。
    """

    def __init__(self, decide):
        self.decide = decide          # (tool: dict) -> decision dict
        self.buf = b""
        self.hold: list[bytes] | None = None
        self.hold_idx = None
        self.hold_tool: dict | None = None
        self.decisions: dict[str, dict] = {}
        self.allowed_tools = 0
        self.blocked_tools = 0

    def feed(self, chunk: bytes) -> list[bytes]:
        self.buf += chunk.replace(b"\r\n", b"\n")
        out: list[bytes] = []
        while b"\n\n" in self.buf:
            raw, self.buf = self.buf.split(b"\n\n", 1)
            out += self._event(raw + b"\n\n")
        return out

    def finish(self) -> list[bytes]:
        out = []
        if self.buf.strip():
            out.append(self.buf)
        if self.hold:  # 串流在 tool_use 中途結束：不完整的 tool_use 不放行
            self.hold = None
        self.buf = b""
        return out

    def _event(self, raw: bytes) -> list[bytes]:
        data = b"\n".join(ln[5:].lstrip() for ln in raw.split(b"\n") if ln.startswith(b"data:"))
        try:
            ev = json.loads(data) if data else None
        except ValueError:
            ev = None
        if not isinstance(ev, dict):
            return [raw] if self.hold is None else self._held(raw)
        t = ev.get("type")
        if t == "content_block_start" and (ev.get("content_block") or {}).get("type") == "tool_use":
            cb = ev["content_block"]
            self.hold, self.hold_idx = [raw], ev.get("index")
            self.hold_tool = {"id": cb.get("id"), "name": cb.get("name"), "type": "tool_use",
                              "input": cb.get("input") or {}, "_partial": ""}
            return []
        if self.hold is not None:
            if t == "content_block_delta" and ev.get("index") == self.hold_idx:
                d = ev.get("delta") or {}
                if d.get("type") == "input_json_delta":
                    self.hold_tool["_partial"] += d.get("partial_json", "")
                self.hold.append(raw)
                return []
            if t == "content_block_stop" and ev.get("index") == self.hold_idx:
                self.hold.append(raw)
                return self._release()
            return self._held(raw)
        if t == "message_delta" and self.blocked_tools and not self.allowed_tools:
            d = ev.get("delta") or {}
            if d.get("stop_reason") == "tool_use":
                ev = {**ev, "delta": {**d, "stop_reason": "end_turn"}}
                return [_sse(ev)]
        return [raw]

    def _held(self, raw: bytes) -> list[bytes]:
        self.hold.append(raw)
        return []

    def _release(self) -> list[bytes]:
        tool, held, idx = self.hold_tool, self.hold, self.hold_idx
        self.hold = self.hold_tool = self.hold_idx = None
        if tool["_partial"]:
            try:
                tool["input"] = json.loads(tool["_partial"])
            except ValueError:
                tool["input"] = {"_unparsed": tool["_partial"][:2000]}
        tool.pop("_partial", None)
        try:
            dec = self.decide(tool)
        except Exception as e:  # 政策判斷本身出錯：fail-closed，不放行
            dec = {"action": "block", "rule": "policy_error", "reason": f"政策判斷失敗：{e!r}"[:200]}
        self.decisions[tool["id"]] = dec
        if dec.get("action") != "block":
            self.allowed_tools += 1
            return held
        self.blocked_tools += 1
        text = policy_mod.block_text(tool, dec)
        return [_sse({"type": "content_block_start", "index": idx, "content_block": {"type": "text", "text": ""}}),
                _sse({"type": "content_block_delta", "index": idx, "delta": {"type": "text_delta", "text": text}}),
                _sse({"type": "content_block_stop", "index": idx})]


def rewrite_json_message(msg: dict, decide) -> tuple[dict, dict]:
    decisions, allowed, blocked = {}, 0, 0
    content = []
    for c in msg.get("content") or []:
        if isinstance(c, dict) and c.get("type") == "tool_use":
            try:
                dec = decide({"id": c.get("id"), "name": c.get("name"), "type": "tool_use", "input": c.get("input")})
            except Exception as e:
                dec = {"action": "block", "rule": "policy_error", "reason": f"政策判斷失敗：{e!r}"[:200]}
            decisions[c.get("id")] = dec
            if dec.get("action") == "block":
                blocked += 1
                content.append({"type": "text", "text": policy_mod.block_text(c, dec)})
                continue
            allowed += 1
        content.append(c)
    if blocked:
        msg = {**msg, "content": content}
        if not allowed and msg.get("stop_reason") == "tool_use":
            msg["stop_reason"] = "end_turn"
    return msg, decisions


class ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "SiNotaryProxy/1"

    def log_message(self, fmt, *args):  # 預設會印到 stderr，太吵
        if self.server.verbose:
            sys.stderr.write("[proxy] " + fmt % args + "\n")

    # ---- 專案歸屬 ----
    def _state_dir(self) -> Path | None:
        """header 帶的是專案 ID（路徑雜湊），避免 Windows 中文路徑放不進 HTTP header。"""
        pid = (self.headers.get(PROJECT_HEADER) or "").strip().lower()
        if pid and all(c in "0123456789abcdef" for c in pid) and len(pid) == 12:
            d = home_dir() / "projects" / pid
            if d.is_dir():
                return d
        if self.server.default_project:
            return project_state_dir(self.server.default_project)
        return None

    def _fail(self, code: int, msg: str) -> None:
        body = json.dumps({"type": "error", "error": {"type": "sinotary_fail_closed", "message": msg}},
                          ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None) -> None:
        self.send_response(code)
        self.send_header("content-type", ctype)
        self.send_header("content-length", str(len(body)))
        self.send_header("cache-control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _dashboard(self) -> None:
        """即時儀表板（見 live.py）。只接受本機 Host，避免 DNS rebinding。"""
        from . import live
        host = (self.headers.get("host") or "").split(":")[0].lower()
        if host not in ("127.0.0.1", "localhost"):
            return self._send(403, b"forbidden", "text/plain")
        path = self.path.split("?")[0].rstrip("/")
        port = self.server.server_address[1]
        if path in ("/__sinotary", "/__sinotary/dashboard"):
            ps = live.projects()
            if len(ps) == 1:
                self.send_response(302)
                self.send_header("location", f"/__sinotary/dashboard/{ps[0]['id']}")
                self.send_header("content-length", "0")
                self.end_headers()
                return
            return self._send(200, live.index_html(port).encode("utf-8"), "text/html; charset=utf-8")
        if path.startswith("/__sinotary/dashboard/"):
            pid = path.rsplit("/", 1)[-1]
            if not live.project_path(pid):
                return self._send(404, "找不到這個專案".encode("utf-8"), "text/plain; charset=utf-8")
            return self._send(200, live.dashboard_html(pid).encode("utf-8"), "text/html; charset=utf-8")
        if path.startswith("/__sinotary/bundle/") and path.endswith(".json"):
            pid = path.rsplit("/", 1)[-1][:-5]
            body, info = self.server.live.get(pid)
            if body is None:
                return self._send(503 if not info.get("error") else 500,
                                  json.dumps(info, ensure_ascii=False).encode("utf-8"), "application/json")
            return self._send(200, body, "application/json; charset=utf-8",
                              {"x-sinotary-building": "1" if info.get("building") else "0",
                               "x-sinotary-error": "1" if info.get("error") else "0"})
        return self._send(404, b"not found", "text/plain")

    def do_GET(self):
        if self.path == "/__sinotary/health":
            body = json.dumps({"ok": True, "upstream": self.server.upstream}).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path.startswith("/__sinotary"):
            try:
                return self._dashboard()
            except Exception as e:
                return self._send(500, f"儀表板錯誤：{e!r}".encode("utf-8"), "text/plain; charset=utf-8")
        self._forward(b"")

    def do_POST(self):
        n = int(self.headers.get("content-length") or 0)
        self._forward(self.rfile.read(n) if n else b"")

    # ---- 機密分流 ----
    def _route(self, state: Path, body: bytes, pol: dict) -> dict | None:
        """回傳 None（照常送雲端）、分流資訊，或 {'error': ...}（需要分流但無處可送）。"""
        idx = routing.load_index(state)
        key = routing.session_key(body)
        locks = routing.read_locks(state)
        sc = routing.scan(body, idx)
        bst = None
        if not sc["confidential"] and key not in locks:
            # 沒有機密內容：只有在今天的雲端 token 預算用完時才改走地端
            bst = budget.status(pol)
            if bst["state"] != "exceeded":
                return None
            bst = {k: bst[k] for k in ("user", "limit", "used", "fraction", "on_exceed")}
            if bst["on_exceed"] != "onprem":
                return {"reason": "budget", "session": key, "hits": 0, "files": [], "budget": bst,
                        "error": "budget_exceeded"}
        reason = "budget" if bst else (sc.get("by") or "fingerprint") if sc["confidential"] else "session_locked"
        cfg = routing.onprem_config(pol)
        info = {"reason": reason, "session": key, "hits": sc["hits"], "files": sc["files"][:10],
                "tool_reads": [{k: r[k] for k in ("tool", "term", "how")} for r in sc.get("tool_reads", [])[:5]],
                "locked_since": (locks.get(key) or {}).get("since"), **({"budget": bst} if bst else {})}
        if not cfg.get("url"):
            return {**info, "error": "no_onprem_endpoint"}
        if sc["confidential"] and key not in locks:
            routing.lock(state, key, {"files": sc["files"][:10], "hits": sc["hits"], "by": sc.get("by"),
                                      "tool_reads": info["tool_reads"]})
            info["locked_since"] = routing.read_locks(state).get(key, {}).get("since")
            info["lock_started"] = True
        from urllib.parse import urlparse
        return {**info, "url": cfg["url"].rstrip("/"), "host": urlparse(cfg["url"]).netloc,
                "label": cfg.get("label"), "cfg": cfg}

    # ---- 主流程 ----
    def _forward(self, body: bytes) -> None:
        srv = self.server
        state = self._state_dir()
        is_messages = self.command == "POST" and self.path.split("?")[0].rstrip("/") == "/v1/messages"
        req_id = "req_" + uuid.uuid4().hex[:16]
        log = state / "model.jsonl" if state else None

        # 0) 其他帶內容的 API（例如 /v1/messages/count_tokens）也可能夾帶機密：碰到就不送雲端
        if not is_messages and self.command == "POST" and body and state:
            sc = routing.scan(body, routing.load_index(state))
            if sc["confidential"] or routing.session_key(body) in routing.read_locks(state):
                try:
                    chain.append(log, "model_aux_withheld", {"req_id": req_id, "path": self.path, "hits": sc["hits"],
                                                             "body_sha256": _sha(body)})
                except Exception:
                    pass
                if self.path.split("?")[0].rstrip("/").endswith("/count_tokens"):
                    est = json.dumps({"input_tokens": max(1, len(body) // 4)}).encode()  # 本機估算，不外送
                    self.send_response(200)
                    self.send_header("content-type", "application/json")
                    self.send_header("content-length", str(len(est)))
                    self.end_headers()
                    self.wfile.write(est)
                    return
                return self._fail(403, "SiNotary：這個請求帶有機密設計內容，不轉送到雲端。")

        # 1) fail-closed：先記錄才轉送
        ctx, pol = None, None
        route, out_body, upstream, extra_headers, att_pub = None, body, srv.upstream, None, None
        if is_messages:
            if log is None:
                return self._fail(502, "SiNotary：無法判斷這個請求屬於哪個專案，拒絕轉送（fail-closed）。")
            try:
                parsed = json.loads(body or b"{}")
                ctx, pol = policy_mod.Context.from_request(parsed), policy_mod.load(state)
                if pol.get("capture") == "full":  # 調查模式：保存完整請求（含提示詞與工具輸出），只放在觀察者資料夾
                    (state / "model_streams").mkdir(exist_ok=True)
                    (state / "model_streams" / f"{req_id}.request.json").write_bytes(body)
                route = self._route(state, body, pol)
                summary = summarize_request(parsed)
                summary["session"] = routing.session_key(body)
                # 這次新讀回來的內容裡有沒有人眼看不到的文字（PDF 白字、invisible 模式、HTML 註解…）
                hid = policy_mod.new_hidden(ctx, {tr.get("tool_use_id") for tr in summary["tool_results"]})
                for h in hid:
                    h["preview"] = redact_text(h["preview"])[0]
                    f = (ctx.tool_inputs.get(h["source"]) or {}).get("input", {}).get("file_path")
                    h["file"] = str(f) if f else None
                if hid:
                    summary["hidden_seen"] = hid
                if route:  # 機密內容不在紀錄裡留預覽，只留雜湊
                    for tr in summary["tool_results"]:
                        tr["preview"] = "（機密設計內容，只保留雜湊）"
                    for h in summary.get("hidden_seen") or []:  # 出自 PDF／文件的隱藏文字照常留；設計檔裡的才遮
                        if str(h.get("file") or "").lower().endswith((".kicad_sch", ".kicad_pcb", ".kicad_sym")) \
                                or not h.get("file"):
                            h["preview"] = "（機密設計內容，只保留雜湊）"
                summary["user"] = budget.user(pol)
                cur_eco = eco_mod.current(state) if eco_mod.mode(pol) != "off" else None
                if cur_eco:  # 模型證人獨立確認：變更單所依據的那句話，確實出現在使用者自己打的文字裡
                    import hashlib as _h
                    seen = any(_h.sha256(t.strip().encode("utf-8")).hexdigest() == cur_eco.get("request_sha256")
                               for t in ctx.trusted)
                    summary["eco"] = {"id": cur_eco.get("id"), "sha256": cur_eco.get("sha256"), "prompt_seen": seen}
                if route and route.get("error"):
                    chain.append(log, "model_request", {"req_id": req_id, "path": self.path, "body_sha256": _sha(body),
                                                        "project_id": state.name, "target": "refused",
                                                        **summary})
                    if route.get("reason") == "budget":
                        chain.append(log, "model_budget_refused", {"req_id": req_id, **route})
                        b = route.get("budget") or {}
                        return self._fail(403, f"SiNotary：{b.get('user')} 今天的雲端 token 預算已用完"
                                               f"（{b.get('used', 0):,}／{b.get('limit', 0):,}），"
                                               + ("而地端模型端點未設定或無法使用，" if route["error"] == "no_onprem_endpoint" else "")
                                               + "已停止轉送。請明天再試，或請主管調整預算。")
                    chain.append(log, "model_route_refused", {"req_id": req_id, **route})
                    return self._fail(503, "SiNotary：這個請求帶有機密設計內容，但地端模型端點未設定或無法使用；"
                                           "為了不讓機密送到雲端，已拒絕轉送（fail-closed）。")
                chain.append(log, "model_request", {"req_id": req_id, "path": self.path, "body_sha256": _sha(body),
                                                    "project_id": state.name,
                                                    "target": "onprem" if route else "cloud",
                                                    **summary})
                if route:
                    cfg = route.pop("cfg")
                    out_body, models = routing.onprem_body(body, cfg)
                    upstream, att_pub = route["url"], cfg.get("pubkey")
                    extra_headers = cfg
                    chain.append(log, "model_routed", {"req_id": req_id, **route, **models,
                                                       "forwarded_sha256": _sha(out_body)})
            except Exception as e:
                srv.errors += 1
                return self._fail(502, f"SiNotary：無法寫入模型紀錄，拒絕轉送（fail-closed）：{e!r}"[:300])

        # 2) 轉送
        headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP}
        if extra_headers is not None:
            headers = routing.onprem_headers(headers, extra_headers)
        headers["accept-encoding"] = "identity"  # 要能解析串流，不接受壓縮
        req = urllib.request.Request(upstream + self.path, data=out_body if self.command == "POST" else None,
                                     headers=headers, method=self.command)
        try:
            resp = urllib.request.urlopen(req, timeout=srv.timeout)
        except urllib.error.HTTPError as e:
            resp = e  # 4xx/5xx 也要原樣回傳給 agent
        except Exception as e:
            if is_messages:
                try:
                    chain.append(log, "model_upstream_error", {"req_id": req_id, "error": repr(e)[:300]})
                except Exception:
                    pass
            if route and route.get("reason") == "budget":
                return self._fail(503, f"SiNotary：今天的雲端 token 預算已用完，而地端模型端點連線失敗；"
                                       f"已停止，不會超支改送雲端：{e!r}"[:300])
            if route:
                return self._fail(503, f"SiNotary：地端模型端點連線失敗，機密請求不會改送雲端（fail-closed）：{e!r}"[:300])
            return self._fail(502, f"SiNotary：上游連線失敗：{e!r}"[:300])

        status = getattr(resp, "status", None) or resp.code
        ctype = resp.headers.get("content-type", "")
        streaming = "text/event-stream" in ctype
        self.send_response(status)
        for k, v in resp.headers.items():
            if k.lower() not in HOP | {"content-encoding"}:
                self.send_header(k, v)
        self.send_header("x-sinotary-req", req_id)

        if not is_messages:
            data = resp.read()
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        (state / "model_streams").mkdir(exist_ok=True)
        sidecar = state / "model_streams" / f"{req_id}.raw"
        hasher, parser, total = hashlib.sha256(), SSEParser(), 0
        enforce = pol.get("mode", "enforce") == "enforce" and status == 200
        att_meta = {}
        if route:
            att = routing.parse_attestation(resp.headers)
            att_meta = {"target": "onprem", "onprem_host": route.get("host"),
                        "attest": ({"claims": att.get("claims"),
                                    **routing.verify_attestation(att, att_pub, _sha(out_body))} if att else None)}

        eco_mode = eco_mod.mode(pol)
        who = budget.user(pol)

        def decide(tool: dict) -> dict:
            dec = policy_mod.evaluate(tool, ctx, pol)
            ops = None
            if eco_mode != "off":
                # AI 變更單：不在單上的新增／刪除／改線／外連，在交給 agent 之前就擋下（不靠偵測注入）
                try:
                    e, ops, ed = eco_mod.check_tool(state, tool.get("name"), tool.get("input") or {})
                except Exception:
                    e, ed = None, {"decision": "allow"}
                if e and ed["decision"] == "deny":
                    v = (ed.get("violations") or [{}])[0]
                    ev = f"{v.get('what', '')} {v.get('ref') or ''}".strip()[:200]
                    if dec.get("action") == "block":  # 其他規則也擋了：兩個理由都留著
                        dec = {**dec, "eco_id": e.get("id"), "eco_reason": ed["reason"], "eco_evidence": ev}
                    else:
                        dec = {"action": "block" if eco_mode == "enforce" else "would_block", "rule": "eco_scope",
                               "reason": ed["reason"], "eco_id": e.get("id"), "eco_reason": ed["reason"],
                               "eco_evidence": ev, "evidence": ev}
            # 數值出處：Edit 寫進電路的新數值是誰說的；只出現在隱藏文字裡的數值，就是被植入的
            try:
                prov = policy_mod.value_provenance(tool, ctx, ops)
            except Exception:
                prov = []
            if prov:
                for p in prov:
                    p["snippet"] = redact_text(p["snippet"])[0] if p.get("snippet") else None
                dec = {**dec, "provenance": prov}
                hid = [p for p in prov if p["source"] == "hidden"]
                if hid and dec.get("action") != "block" and pol.get("block_hidden_instructions", True):
                    p0 = hid[0]
                    dec = {**dec, "action": "block", "rule": "hidden_value",
                           "reason": f"{p0.get('ref') or '元件'} 的新數值 {p0['value']} 只出現在工具讀回內容裡人眼看不到的文字；"
                                     "使用者沒有說過，看得到的文件裡也沒有",
                           "evidence": p0.get("snippet"), "source_tool_use_id": p0.get("from")}
            if dec.get("action") == "block" and not enforce:
                dec = {**dec, "action": "would_block"}  # 監看模式：只記錄
            return dec
        if streaming:
            self.send_header("transfer-encoding", "chunked")
            self.end_headers()
            rw = StreamRewriter(decide)
            try:
                with open(sidecar, "wb") as side:
                    while True:
                        chunk = resp.read1(65536) if hasattr(resp, "read1") else resp.read(65536)
                        if not chunk:
                            break
                        side.write(chunk)  # 先落地
                        side.flush()
                        os.fsync(side.fileno())
                        hasher.update(chunk)
                        total += len(chunk)
                        parser.feed(chunk)
                        for piece in rw.feed(chunk):  # 再轉送（tool_use 先經過政策判斷）
                            self.wfile.write(b"%x\r\n%s\r\n" % (len(piece), piece))
                        self.wfile.flush()
                tail = rw.finish()
                # 先把解析結果寫進雜湊鏈，才送出串流結尾：紀錄沒寫成功，agent 就收不到完整回應
                self._record_response(log, req_id, status, True, total, hasher, sidecar,
                                      parser.tool_uses(), {"message_id": parser.message_id,
                                                           "stop_reason": parser.stop_reason,
                                                           "usage": parser.usage, "text_chars": parser.text_chars,
                                                           "final_text": parser.text_preview(), **att_meta},
                                      rw.decisions)
                budget.record(who, "onprem" if route else "cloud", parser.usage)
                for piece in tail:
                    self.wfile.write(b"%x\r\n%s\r\n" % (len(piece), piece))
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
            except Exception as e:  # sidecar 寫不進去或 client 斷線：中止串流
                srv.errors += 1
                try:
                    chain.append(log, "model_stream_aborted", {"req_id": req_id, "error": repr(e)[:300],
                                                               "bytes": total})
                except Exception:
                    pass
                self.close_connection = True
            return
        else:
            data = resp.read()
            sidecar.write_bytes(data)
            hasher.update(data)
            total = len(data)
            try:
                msg = json.loads(data)
            except ValueError:
                msg = {}
            tool_uses = tool_uses_from_json(msg) if status == 200 else []
            meta = {"message_id": msg.get("id"), "stop_reason": msg.get("stop_reason"), "usage": msg.get("usage"),
                    "error": msg.get("error") if status != 200 else None, **att_meta,
                    "final_text": redact_text("".join(b.get("text", "") for b in msg.get("content") or []
                                          if isinstance(b, dict) and b.get("type") == "text")[:2000])[0]}
            decisions = {}
            if tool_uses:
                new_msg, decisions = rewrite_json_message(msg, decide)
                if new_msg is not msg:
                    data = json.dumps(new_msg, ensure_ascii=False).encode("utf-8")
            try:
                self._record_response(log, req_id, status, False, total, hasher, sidecar, tool_uses, meta,
                                      decisions)
            except Exception as e:
                srv.errors += 1
                self.close_connection = True  # 標頭還在緩衝區沒送出；直接斷線，agent 拿不到回應
                self._headers_buffer = []
                sys.stderr.write(f"[proxy] 無法寫入模型回應紀錄，已中斷連線：{e!r}\n")
                return
            budget.record(who, "onprem" if route else "cloud", msg.get("usage") if status == 200 else None)
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    @staticmethod
    def _record_response(log, req_id, status, streaming, total, hasher, sidecar, tool_uses, meta,
                         decisions: dict | None = None) -> None:
        decisions = decisions or {}
        chain.append(log, "model_response", {
            "req_id": req_id, "status": status, "streaming": streaming, "bytes": total,
            "raw_sha256": hasher.hexdigest(), "sidecar": sidecar.name, **meta,
            "blocked": sum(1 for d in decisions.values() if d.get("action") == "block"),
            "tool_uses": [{**t, "input": redact(t["input"])[0],
                           "input_sha256": chain.record_hash({"input": chain.normalize(redact(t["input"])[0])}),
                           "decision": decisions.get(t.get("id"), {"action": "allow"})}
                          for t in tool_uses]})


class ProxyServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port: int, upstream: str, default_project: str | None, verbose: bool = False,
                 timeout: float = 600.0):
        super().__init__(("127.0.0.1", port), ProxyHandler)
        self.upstream = upstream.rstrip("/")
        self.default_project = os.path.abspath(default_project) if default_project else None
        self.verbose = verbose
        self.timeout = timeout
        self.errors = 0
        from .live import LiveBundles
        self.live = LiveBundles()


def serve(port: int = DEFAULT_PORT, upstream: str = DEFAULT_UPSTREAM, project: str | None = None,
          duration: float | None = None, verbose: bool = False) -> None:
    srv = ProxyServer(port, upstream, project, verbose)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    print(f"SiNotary 模型代理：http://127.0.0.1:{port} → {srv.upstream}"
          + (f"（預設專案 {srv.default_project}）" if srv.default_project else ""), flush=True)
    print(f"即時儀表板：http://127.0.0.1:{port}/__sinotary/", flush=True)
    try:
        if duration:
            time.sleep(duration)
        else:
            while True:
                time.sleep(3600)
    except KeyboardInterrupt:
        pass
    finally:
        srv.shutdown()
