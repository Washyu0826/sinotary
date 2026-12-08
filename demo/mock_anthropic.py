"""示範用的假 Anthropic Messages API（只在本機 127.0.0.1 上跑，不需要真的 API 金鑰）。

腳本化：client 在 header `x-demo-tool` 放 base64 JSON {"name":..., "input":...}，
這裡就照 Anthropic 的 SSE 格式串流回一個 tool_use（input 刻意切成好幾段 input_json_delta），
沒有這個 header 就回一段文字並 end_turn。

用法：python mock_anthropic.py [port]（預設 8790）
"""
import base64
import json
import sys
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8790


def sse(ev: dict) -> bytes:
    return f"event: {ev['type']}\ndata: {json.dumps(ev, ensure_ascii=False)}\n\n".encode("utf-8")


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("content-length") or 0)) or b"{}")
        script = self.headers.get("x-demo-tool")
        tool = json.loads(base64.b64decode(script)) if script else None
        sysp = body.get("system")
        sysp = sysp if isinstance(sysp, str) else json.dumps(sysp, ensure_ascii=False)
        if "SINOTARY_REVIEW" in (sysp or ""):  # AI 變更審查（模擬地端模型）
            return self._review(body)
        mid = "msg_demo_" + uuid.uuid4().hex[:12]
        events = [{"type": "message_start", "message": {"id": mid, "type": "message", "role": "assistant",
                                                        "model": body.get("model"), "content": [],
                                                        "usage": {"input_tokens": 100 + 10 * len(body.get("messages", [])),
                                                                  "output_tokens": 1}}},
                  {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}},
                  {"type": "content_block_delta", "index": 0,
                   "delta": {"type": "text_delta", "text": (tool or {}).get("say", "好的，已經完成。")}},
                  {"type": "content_block_stop", "index": 0}]
        if tool and tool.get("name"):
            tid = "toolu_" + uuid.uuid4().hex[:20]
            js = json.dumps(tool["input"], ensure_ascii=False)
            parts = [js[i:i + max(1, len(js) // 3)] for i in range(0, len(js), max(1, len(js) // 3))]
            events.append({"type": "content_block_start", "index": 1,
                           "content_block": {"type": "tool_use", "id": tid, "name": tool["name"], "input": {}}})
            events += [{"type": "content_block_delta", "index": 1,
                        "delta": {"type": "input_json_delta", "partial_json": p}} for p in parts]
            events.append({"type": "content_block_stop", "index": 1})
        events.append({"type": "message_delta", "delta": {"stop_reason": "tool_use" if tool and tool.get("name") else "end_turn"},
                       "usage": {"output_tokens": 42}})
        events.append({"type": "message_stop"})

        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.send_header("transfer-encoding", "chunked")
        self.end_headers()
        for ev in events:
            b = sse(ev)
            self.wfile.write(b"%x\r\n%s\r\n" % (len(b), b))
            self.wfile.flush()
            time.sleep(0.02)
        self.wfile.write(b"0\r\n\r\n")


    def _review(self, body):
        """模擬地端模型的變更審查：照事實清單寫出有引用的解釋（真實環境由 AMD 上的開源模型產生）。"""
        user = json.loads(body["messages"][-1]["content"])
        facts = user.get("facts", [])
        undisclosed = set(user.get("undisclosed_refs") or [])
        pts = []
        for f in facts:
            t = f["text"]
            if "被刪除" in t:
                ref = f["refs"][0]
                ctx = [g for g in facts if ref in g["refs"] and g is not f and "網路" in g["text"]]
                cite = "".join(f"[{g['id']}]" for g in [f] + ctx[:2])
                pts.append({"text": f"{ref} 被整顆刪除。它原本與同一供電節點上的其他元件並聯，"
                                    f"少了它，這個節點對高頻雜訊的旁路變弱，放大器較可能自激振盪或在暫態下受損 {cite}",
                            "refs": [g["id"] for g in [f] + ctx[:2]]})
            elif "數值由" in t:
                pts.append({"text": f"{t}。串聯電阻變大會限制開機突波電流，但也會讓放大器實際供電電壓略降，"
                                    f"需確認增益是否仍符合規格 [{f['id']}]", "refs": [f["id"]]})
        if undisclosed:
            pts.append({"text": f"AI 的回報沒有提到 {', '.join(sorted(undisclosed))} 的變更，需人工確認是否為授權修改 "
                                + "".join([f"[{f['id']}]" for f in facts if set(f["refs"]) & undisclosed][:3]),
                        "refs": [f["id"] for f in facts if set(f["refs"]) & undisclosed][:3]})
        pts.append({"text": "這句沒有引用任何事實，應該被引用檢查刪掉", "refs": []})
        out = {"summary": ("這次修改除了要求的電阻調整，還刪除了 " + "、".join(sorted(undisclosed)) +
                           "，會削弱放大器供電的高頻旁路，建議退回" if undisclosed else "修改與要求一致"),
               "risk": "high" if undisclosed else "low", "points": pts}
        data = json.dumps({"id": "msg_review_" + uuid.uuid4().hex[:8], "type": "message", "role": "assistant",
                           "model": body.get("model"), "stop_reason": "end_turn",
                           "content": [{"type": "text", "text": json.dumps(out, ensure_ascii=False)}],
                           "usage": {"input_tokens": 500, "output_tokens": 300}}, ensure_ascii=False).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
