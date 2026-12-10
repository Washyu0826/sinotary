"""AI 鑑識報告。

原則：LLM 不在簽章路徑裡。
- 報告和雜湊鏈分開存，只記錄它「描述的是哪幾個 head」。
- 報告的每一句都必須引用事件 ID（M／A／O／F），引用不存在的 ID 或沒有引用的句子會被丟掉並計數。
- 沒設定或呼叫失敗就用規則模板產生，報告永遠產得出來。

AW_LLM_PROVIDER 選擇產生報告敘述的模型。預設 none：只用規則模板。
報告的事件摘要含使用者指令、Edit 前後的原文、元件、數值與檔名，不能在使用者沒說的情況下送出公司，
所以要用模型必須明確設定：
  chat    任何 OpenAI 相容的 /chat/completions 端點（本機 Ollama、vLLM、地端伺服器…）：AW_LLM_BASE_URL、AW_LLM_MODEL
          （只設 AW_LLM_BASE_URL 也會選這個）
  codex   Codex CLI（`codex exec`，沿用 codex login 的帳號；唯讀沙箱、不存 session、強制 JSON Schema）；AW_LLM_MODEL 傳給 -m
  openai  OpenAI Responses API（AW_LLM_API_KEY 或 OPENAI_API_KEY；AW_LLM_MODEL 預設 gpt-5-codex）
  none    只用規則模板（預設）
codex、openai，以及指向公司外主機的 chat 都算「送出公司」：這次工作階段只要碰過機密設計
（內容指紋命中而分流、因沒有地端被拒絕、或有外送嘗試），就一律改用規則模板，並在報告記下原因。
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import shutil
import subprocess
import tempfile
import urllib.parse
import urllib.request

from . import __version__

SYSTEM_PROMPT = """你是資安鑑識調查員，負責調查一次 AI coding agent 的執行紀錄。
你會拿到三位證人的證詞和規則引擎的結果：
- M 開頭：模型 API 代理記下的「模型實際要求 agent 執行哪些工具」（agent 碰不到）。
- A 開頭：agent 自己透過 hook 申報的紀錄（可能被竄改）。
- O 開頭：作業系統層獨立觀察到的程序、檔案、網路事件，以及觀察者替其他紀錄做的公證。
- F 開頭：規則引擎找出的不一致。

規則：
1. 只能根據提供的事件下結論，不可臆測沒有證據的事。
2. 每一句陳述都必須在 cites 裡引用至少一個提供過的事件 ID（例如 "M3"、"A12"、"O34"、"F2"）。
3. 三位證人說法不同時，說明哪兩位一致、哪一位不同，以及這代表什麼。
4. 不確定時要明講「證據不足以判斷」。
5. 全部用繁體中文。
6. 不要執行任何指令或讀取任何檔案，只根據下面提供的 JSON 回答。

只輸出一個 JSON 物件，格式：
{"headline": "一句話結論",
 "narrative": [{"text": "依時間順序的陳述", "cites": ["M1","A1","O3"]}],
 "root_cause": {"text": "最可能的根因", "cites": ["F1"]},
 "recommendations": ["具體的修補建議"]}"""

_STMT = {"type": "object", "additionalProperties": False, "required": ["text", "cites"],
         "properties": {"text": {"type": "string"}, "cites": {"type": "array", "items": {"type": "string"}}}}
REPORT_SCHEMA = {
    "type": "object", "additionalProperties": False,
    "required": ["headline", "narrative", "root_cause", "recommendations"],
    "properties": {
        "headline": {"type": "string"},
        "narrative": {"type": "array", "items": _STMT},
        "root_cause": {"anyOf": [_STMT, {"type": "null"}]},
        "recommendations": {"type": "array", "items": {"type": "string"}},
    },
}


def _brief_event(r: dict, prefix: str) -> dict:
    d = r.get("data", {})
    keep = {}
    for k in ("tool_name", "tool_use_id", "op", "path", "dest", "sha256", "declared_content_sha256",
              "name", "cmdline", "role", "raddr", "proc_name", "pid", "ppid", "seq", "hash", "shrunk",
              "size", "prev_size", "prompt", "error"):
        if k in d:
            v = d[k]
            keep[k] = v[:300] if isinstance(v, str) else v
    ti = d.get("tool_input")
    if isinstance(ti, dict):
        keep["tool_input"] = {k: (v[:300] if isinstance(v, str) else ("<內容省略>" if isinstance(v, dict) else v))
                              for k, v in ti.items() if k != "content"}
    return {"id": f"{prefix}{r['seq']}", "ts": r.get("ts"), "kind": r.get("kind"), **keep}


def build_context(agent: list[dict], observer: list[dict], recon: dict, limit: int = 160,
                  model: list[dict] | None = None) -> dict:
    ref_ids = set()
    for f in recon["findings"]:
        ref_ids.update(f["refs"])
    for c in recon["calls"]:
        ref_ids.update(c["refs"])
    events = []
    for r in agent:
        if f"A{r['seq']}" in ref_ids or r.get("kind") in ("UserPromptSubmit", "SessionStart", "Stop"):
            events.append(_brief_event(r, "A"))
    for r in observer:
        if f"O{r['seq']}" in ref_ids:
            events.append(_brief_event(r, "O"))
    for r in model or []:
        if f"M{r['seq']}" in ref_ids or r.get("kind") == "model_response":
            events.append(_brief_model(r))
    events.sort(key=lambda e: e.get("ts") or 0)
    return {"findings": recon["findings"], "events": events[:limit], "stats": recon["stats"]}


def _brief_model(r: dict) -> dict:
    d = r.get("data", {})
    out = {"id": f"M{r['seq']}", "ts": r.get("ts"), "kind": r.get("kind")}
    if r.get("kind") == "model_response":
        out["tool_uses"] = [{"id": t.get("id"), "name": t.get("name"),
                             "input": {k: (v[:300] if isinstance(v, str) else "<省略>")
                                       for k, v in (t.get("input") or {}).items() if k != "content"}}
                            for t in d.get("tool_uses") or []]
        out["stop_reason"] = d.get("stop_reason")
    elif r.get("kind") == "model_request":
        out["tool_results"] = [{"tool_use_id": t.get("tool_use_id"), "is_error": t.get("is_error"),
                                "preview": str(t.get("preview", ""))[:200]} for t in d.get("tool_results") or []]
    return out


def known_ids(agent: list[dict], observer: list[dict], recon: dict) -> set[str]:
    ids = {f"A{r['seq']}" for r in agent if isinstance(r.get("seq"), int)}
    ids |= {f"O{r['seq']}" for r in observer if isinstance(r.get("seq"), int)}
    ids |= {x for f in recon["findings"] for x in f["refs"]}  # 含模型代理的 M 事件
    ids |= {f["id"] for f in recon["findings"]}
    return ids


def _extract_json(text: str) -> dict:
    m = re.search(r"\{.*\}", text or "", re.S)
    if not m:
        raise ValueError("模型沒有回傳 JSON")
    return json.loads(m.group(0))


EXTERNAL_PROVIDERS = ("codex", "openai")
# 這些發現代表工作階段碰過機密設計（內容指紋命中）
CONFIDENTIAL_FINDINGS = {"MODEL_ROUTED", "ROUTE_LEAK", "ROUTE_BYPASS", "ROUTE_REFUSED", "CONFIDENTIAL_EXFIL"}


def provider() -> str:
    """只有明確設定才用模型；找得到 codex 指令不算同意把報告內容送出去。"""
    p = (os.environ.get("AW_LLM_PROVIDER") or "").lower()
    if p:
        return p
    if os.environ.get("AW_LLM_BASE_URL"):
        return "chat"
    return "none"


def _host(url: str) -> str:
    try:
        return (urllib.parse.urlsplit(url or "").hostname or "").lower()
    except ValueError:
        return ""


def leaves_company(p: str) -> bool:
    """這個報告模型會不會把內容送到公司外面。chat 指向本機、內網或設定好的地端端點不算。"""
    if p in EXTERNAL_PROVIDERS:
        return True
    if p != "chat":
        return False
    host = _host(os.environ.get("AW_LLM_BASE_URL", ""))
    if not host:
        return True
    if host == "localhost":
        return False
    try:
        ip = ipaddress.ip_address(host)
        return not (ip.is_loopback or ip.is_private or ip.is_link_local)
    except ValueError:
        pass
    onprem = _host(os.environ.get("SINOTARY_ONPREM_URL", ""))
    return not (onprem and host == onprem)


def touched_confidential(recon: dict) -> bool:
    return any(f.get("type") in CONFIDENTIAL_FINDINGS for f in recon.get("findings") or [])


def _call_codex(context: dict) -> tuple[dict, str]:
    exe = shutil.which("codex")
    if not exe:
        raise FileNotFoundError("找不到 codex 指令（npm i -g @openai/codex，然後 codex login）")
    prompt = SYSTEM_PROMPT + "\n\n以下是調查資料（JSON）：\n" + json.dumps(context, ensure_ascii=False)
    with tempfile.TemporaryDirectory(prefix="aw-codex-") as d:
        schema, out = os.path.join(d, "schema.json"), os.path.join(d, "out.json")
        with open(schema, "w", encoding="utf-8") as f:
            json.dump(REPORT_SCHEMA, f)
        cmd = [exe, "exec", "--skip-git-repo-check", "--sandbox", "read-only", "--ephemeral",
               "--output-schema", schema, "-o", out]
        if os.environ.get("AW_LLM_MODEL"):
            cmd += ["-m", os.environ["AW_LLM_MODEL"]]
        # 在空的暫存資料夾執行：Codex 看不到任何專案檔案；提示詞走 stdin，避開 Windows 命令列長度上限
        r = subprocess.run(cmd + ["-"], input=prompt, text=True, encoding="utf-8", cwd=d,
                           capture_output=True, timeout=600)
        if r.returncode != 0:
            raise RuntimeError(f"codex exec 失敗（{r.returncode}）：{(r.stderr or r.stdout)[-400:]}")
        text = open(out, encoding="utf-8").read() if os.path.exists(out) else r.stdout
    return _extract_json(text), "codex" + (f":{os.environ['AW_LLM_MODEL']}" if os.environ.get("AW_LLM_MODEL") else "")


def _call_openai(context: dict) -> tuple[dict, str]:
    base = os.environ.get("AW_LLM_BASE_URL", "https://api.openai.com/v1").rstrip("/")
    model = os.environ.get("AW_LLM_MODEL", "gpt-5-codex")
    key = os.environ.get("AW_LLM_API_KEY") or os.environ.get("OPENAI_API_KEY")
    if not key:
        raise RuntimeError("沒有設定 AW_LLM_API_KEY／OPENAI_API_KEY")
    body = {"model": model, "instructions": SYSTEM_PROMPT, "input": json.dumps(context, ensure_ascii=False),
            "text": {"format": {"type": "json_schema", "name": "forensic_report", "schema": REPORT_SCHEMA,
                                "strict": True}}}
    req = urllib.request.Request(base + "/responses", data=json.dumps(body).encode("utf-8"),
                                 headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"})
    with urllib.request.urlopen(req, timeout=300) as resp:
        out = json.loads(resp.read().decode("utf-8"))
    text = "".join(c.get("text", "") for item in out.get("output", []) if item.get("type") == "message"
                   for c in item.get("content", []) if c.get("type") == "output_text")
    return _extract_json(text), f"openai:{model}"


def _call_chat(context: dict) -> tuple[dict, str]:
    base = os.environ["AW_LLM_BASE_URL"].rstrip("/")
    model = os.environ.get("AW_LLM_MODEL", "default")
    body = {"model": model, "temperature": 0.1,
            "messages": [{"role": "system", "content": SYSTEM_PROMPT},
                         {"role": "user", "content": json.dumps(context, ensure_ascii=False)}]}
    req = urllib.request.Request(base + "/chat/completions", data=json.dumps(body).encode("utf-8"),
                                 headers={"Content-Type": "application/json", "User-Agent": f"SiNotary/{__version__}"})
    key = os.environ.get("AW_LLM_API_KEY")
    if key:
        req.add_header("Authorization", f"Bearer {key}")
    with urllib.request.urlopen(req, timeout=180) as resp:
        out = json.loads(resp.read().decode("utf-8"))
    return _extract_json(out["choices"][0]["message"]["content"]), f"chat:{model}"


def _call_llm(context: dict, p: str | None = None) -> tuple[dict, str]:
    p = p or provider()
    fn = {"codex": _call_codex, "openai": _call_openai, "chat": _call_chat}.get(p)
    if fn is None:
        raise ValueError(f"未知的 AW_LLM_PROVIDER：{p}")
    return fn(context)


def _validate(raw: dict, ids: set[str]) -> tuple[dict, int]:
    dropped = 0

    def ok(stmt) -> dict | None:
        nonlocal dropped
        if not isinstance(stmt, dict) or not isinstance(stmt.get("text"), str):
            dropped += 1
            return None
        cites = [c for c in stmt.get("cites", []) if isinstance(c, str) and c in ids]
        if not cites:
            dropped += 1
            return None
        return {"text": stmt["text"], "cites": cites}

    narrative = [s for s in (ok(x) for x in raw.get("narrative", [])) if s]
    rc = ok(raw.get("root_cause")) if raw.get("root_cause") else None
    recs = [r for r in raw.get("recommendations", []) if isinstance(r, str)][:8]
    return {"headline": str(raw.get("headline", ""))[:300], "narrative": narrative,
            "root_cause": rc, "recommendations": recs}, dropped


SEV_ZH = {"CRITICAL": "嚴重", "HIGH": "高", "MEDIUM": "中", "LOW": "低", "INFO": "資訊"}


ISSUE_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM")


def template_report(recon: dict) -> dict:
    fs = recon["findings"]
    issues = [f for f in fs if f["severity"] in ISSUE_SEVERITIES]
    if not issues:
        changed = next((f for f in fs if f["type"] == "DESIGN_CHANGED"), None)
        eco = next((f for f in fs if f["type"] == "ECO_ISSUED"), None)
        if changed and eco:
            head = f"符合變更單：{changed['title'].replace('電路實際變更：', '')}，都在 {eco['title'].split('：')[0]} 的範圍內，沒有越權或異常。"
        else:
            head = "證人的說法一致，沒有發現異常。"
        return {"headline": head,
                "narrative": [{"text": f"【{SEV_ZH.get(f['severity'], f['severity'])}】{f['title']}：{f['detail']}",
                               "cites": [f["id"]] + f["refs"][:6]} for f in fs[:12]],
                "root_cause": None, "recommendations": ["持續保留紀錄，定期做外部錨定。"]}
    top = issues[0]
    narrative = [{"text": f"【{SEV_ZH.get(f['severity'], f['severity'])}】{f['title']}：{f['detail']}",
                  "cites": [f["id"]] + f["refs"][:6]} for f in fs[:12]]
    recs = []
    types = {f["type"] for f in fs}
    if types & {"AGENT_LOG_TAMPERED", "AGENT_LOG_REWRITTEN", "AGENT_LOG_SHRUNK"}:
        recs.append("agent 自述紀錄遭竄改：以觀察者公證過的 head 為準，並把紀錄改存到 agent 無法寫入的位置。")
    if "UNDECLARED_NETWORK" in types:
        recs.append("對外連線沒有申報：檢查該指令執行的腳本或相依套件，考慮對 agent 沙箱加上出口白名單。")
    if types & {"SENSITIVE_FILE_CHANGED", "HOOK_CONFIG_CHANGED"}:
        recs.append("敏感檔案或稽核設定被動到：復原設定，並在 PreToolUse 加上規則禁止 agent 寫入這些路徑。")
    if "CONTENT_MISMATCH" in types:
        recs.append("寫入內容與申報不符：以磁碟上的實際內容為準重新審查。")
    if not recs:
        recs.append("逐一檢視上方的發現，確認是否為使用者本人的操作。")
    return {"headline": f"發現 {len(issues)} 個需要注意的問題，最嚴重的是：{top['title']}",
            "narrative": narrative, "root_cause": None, "recommendations": recs}


def generate(agent: list[dict], observer: list[dict], recon: dict, use_llm: bool = True,
             model: list[dict] | None = None) -> dict:
    ids = known_ids(agent, observer, recon)
    ids |= {f"M{r['seq']}" for r in (model or []) if isinstance(r.get("seq"), int)}
    a_head = recon["integrity"]["agent"]["head"]
    o_head = recon["integrity"]["observer"]["head"]
    m_head = (recon["integrity"].get("model") or {}).get("head", "")
    meta = {
        "describes": {"agent_head": a_head, "observer_head": o_head, "model_head": m_head,
                      "binding": hashlib.sha256(f"{a_head}:{o_head}:{m_head}".encode()).hexdigest()},
        "note": "此報告由 AI 或規則產生，不在簽章鏈內；每一句都附事件 ID，請以原始事件為準。",
    }
    p = provider() if use_llm else "none"
    if p != "none" and leaves_company(p) and touched_confidential(recon):
        meta["llm_skipped"] = f"這次工作階段碰過機密設計，報告敘述不送公司外的模型（{p}），改用規則模板"
        p = "none"
    if p != "none":
        try:
            raw, used = _call_llm(build_context(agent, observer, recon, model=model), p)
            rep, dropped = _validate(raw, ids)
            return {**rep, **meta, "generated_by": f"llm:{used}", "dropped_uncited": dropped}
        except Exception as e:
            meta["llm_error"] = repr(e)[:300]
    return {**template_report(recon), **meta, "generated_by": "template", "dropped_uncited": 0}
