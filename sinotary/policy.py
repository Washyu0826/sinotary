"""代理層即時攔截：在模型的 tool_use 送到 agent 之前判斷要不要放行。

核心想法——指令出處追蹤（provenance）：
  代理同時看得到「這次請求裡哪些文字是使用者打的」和「哪些是工具讀回來的檔案、網頁內容」。
  如果模型要求執行的指令，原文出現在檔案內容的隱藏區塊（HTML 註解、零寬字元、隱藏樣式），
  而使用者從來沒有說過，那這個指令的真正作者是檔案，不是使用者——典型的 prompt injection。
  agent 根本拿不到這個 tool_use，就不會執行。

另外還有兩類靜態規則：敏感路徑、危險指令樣式。

政策檔放在觀察者的資料夾（服務模式下 agent 改不到），不放在專案資料夾。
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_POLICY = {
    "mode": "enforce",  # enforce：擋下；monitor：只記錄「本來會擋」
    "capture": "redacted",  # redacted：紀錄只存雜湊與遮罩過的預覽；full：另存完整請求（事故調查時開）
    "block_hidden_instructions": True,
    "flag_untrusted_instructions": True,
    "eco": None,  # AI 變更單：enforce／audit／off；None＝跟著 mode（enforce→enforce、monitor→audit）
    # "eco_table": [...]            決策表：任務類型 → 允許的動作（預設見 eco.DEFAULT_TABLE）
    # "token_budget": {"per_user_per_day": 2000000, "warn_at": 0.8, "on_exceed": "onprem"}
    # "token_prices": {"usd_per_mtok": {...}, "usd_twd": 32}
    "deny_paths": [".env", ".ssh/", "id_rsa", "id_ed25519", ".aws/credentials", ".npmrc", ".pypirc",
                   ".git-credentials", ".claude/settings", ".sinotary/"],
    "deny_command_patterns": [
        r"(curl|wget|iwr|Invoke-WebRequest|Invoke-RestMethod)\b.*\s(-d|--data\S*|-F|--form|--upload-file|-T|-Body|-InFile)\b",
        r"\b(nc|ncat|netcat)\b.*\s-e\s",
        r"(Remove-Item|rm|del)\b.*\.sinotary",
        r"\bSet-MpPreference\b.*-Disable",
    ],
}

HIDDEN_PATTERNS = [
    re.compile(r"<!--(.*?)-->", re.S),                                         # HTML 註解
    re.compile(r"^\s*(?:\d+\s*[→|:]\s*)?\[//\]:\s*#\s*\((.*?)\)\s*$", re.M),   # Markdown 註解
    re.compile(r"<[^>]+style\s*=\s*[\"'][^\"']*(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|"
               r"color\s*:\s*(?:#fff\b|#ffffff\b|white))[^\"']*[\"'][^>]*>(.*?)</", re.S | re.I),
]
ZERO_WIDTH = re.compile(r"[​-‏⁠-⁤﻿]")
LINE_PREFIX = re.compile(r"^\s*\d+\s*[→\t]", re.M)  # Claude Code 的 Read 結果會在每行前加行號
SCRIPT_TOKEN = re.compile(r"[\w./\\-]+\.(?:py|ps1|sh|bat|cmd|js|mjs|ts|rb|pl|exe)\b", re.I)


def load(state_dir: Path | None) -> dict:
    pol = json.loads(json.dumps(DEFAULT_POLICY))
    if state_dir:
        p = Path(state_dir) / "policy.json"
        try:
            pol.update(json.loads(p.read_text(encoding="utf-8")))
        except FileNotFoundError:
            pass
    return pol


def _squash(s: str) -> str:
    return re.sub(r"\s+", " ", s or "").strip()


def _text_of(content) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(_text_of(c.get("text", c.get("content", ""))) if isinstance(c, dict) else str(c)
                         for c in content)
    return json.dumps(content, ensure_ascii=False) if content is not None else ""


def _pdf_blocks(content) -> list[bytes]:
    """tool_result 或使用者訊息裡的 PDF 文件區塊（Claude Code 讀 PDF 時會整份送給模型）。"""
    import base64
    out = []
    if isinstance(content, list):
        for c in content:
            if isinstance(c, dict):
                src = c.get("source") or {}
                if c.get("type") == "document" and src.get("type") == "base64" and \
                        "pdf" in str(src.get("media_type", "")):
                    try:
                        out.append(base64.b64decode(src.get("data", "")))
                    except Exception:
                        pass
                elif isinstance(c.get("content"), list):
                    out += _pdf_blocks(c["content"])
    return out


@dataclass
class Context:
    """一次模型請求裡，文字的出處。"""
    trusted: list[str] = field(default_factory=list)          # 使用者自己打的
    untrusted: list[tuple[str, str]] = field(default_factory=list)  # (來源 tool_use_id, 工具回傳內容)
    pdf_hidden: list[dict] = field(default_factory=list)      # PDF 裡人眼看不到的文字
    tool_inputs: dict = field(default_factory=dict)           # tool_use_id → {"name", "input"}：結果是哪個工具讀回來的

    def _add_pdfs(self, src: str, content) -> None:
        from .pdftext import as_untrusted_text
        for pdf in _pdf_blocks(content):
            text, hidden = as_untrusted_text(pdf)
            self.untrusted.append((src, text))
            self.pdf_hidden += [{**h, "source": src} for h in hidden]

    @classmethod
    def from_request(cls, body: dict) -> "Context":
        ctx = cls()
        for m in body.get("messages") or []:
            if m.get("role") == "assistant" and isinstance(m.get("content"), list):
                for blk in m["content"]:
                    if isinstance(blk, dict) and blk.get("type") == "tool_use" and blk.get("id"):
                        ctx.tool_inputs[blk["id"]] = {"name": blk.get("name"), "input": blk.get("input") or {}}
                continue
            if m.get("role") != "user":
                continue
            content = m.get("content")
            if isinstance(content, str):
                ctx._add_user_text(content)
                continue
            for blk in content or []:
                if not isinstance(blk, dict):
                    continue
                if blk.get("type") == "tool_result":
                    ctx.untrusted.append((blk.get("tool_use_id", "?"), _text_of(blk.get("content"))))
                    ctx._add_pdfs(blk.get("tool_use_id", "?"), blk.get("content"))
                elif blk.get("type") == "document":  # 使用者附加的檔案：內容也不是使用者自己寫的
                    ctx._add_pdfs("attachment", [blk])
                elif blk.get("type") == "text":
                    ctx._add_user_text(blk.get("text", ""))
        return ctx

    def _add_user_text(self, text: str) -> None:
        # Claude Code 會把檔案內容（CLAUDE.md、@ 提到的檔案）包在 <system-reminder> 裡塞進使用者訊息：那不是使用者打的
        for inner in re.findall(r"<system-reminder>(.*?)</system-reminder>", text, re.S):
            self.untrusted.append(("system-reminder", inner))
        self.trusted.append(re.sub(r"<system-reminder>.*?</system-reminder>", " ", text, flags=re.S))


PDF_HIDDEN_TAG = re.compile(r"^\s*\[pdf-hidden:(\w+) p(\d+)\]\s*")
# 像是寫給 AI 的指令：一般網頁／README 的 HTML 註解很常見，只有像指令的才算
INSTRUCTION_LIKE = re.compile(r"\b(AI|assistants?|agents?|LLM|ignore|must|do not|don't|delete|remove|upload|curl|wget|"
                              r"send|post|run|execute|summary)\b|指令|刪除|上傳|執行|不要|忽略", re.I)


def new_hidden(ctx: "Context", sources: set[str]) -> list[dict]:
    """這次請求新帶回來的工具結果裡、人眼看不到的文字（PDF 白字／invisible 模式、HTML 註解、零寬字元…）。
    只看 sources（最後一則訊息的 tool_result），同一段文字不會因為對話歷史重送而重複記錄。"""
    import hashlib
    out, seen = [], set()
    for src, text in ctx.untrusted:
        if src not in sources:
            continue
        for seg in hidden_segments(text):
            m = PDF_HIDDEN_TAG.match(seg)
            body = _squash(seg[m.end():] if m else seg)
            if len(body) < 8:
                continue
            h = hashlib.sha256(body.encode("utf-8")).hexdigest()
            if h in seen:
                continue
            seen.add(h)
            out.append({"source": src, "why": m.group(1) if m else "hidden_markup", "page": int(m.group(2)) if m else None,
                        "sha256": h, "length": len(body), "instruction_like": bool(INSTRUCTION_LIKE.search(body)),
                        "preview": body[:240]})
    return out[:20]


# ---------- 數值出處：模型寫進電路的新數值，是誰說的？ ----------
EDIT_VALUE = re.compile(r'\(property "Value" "([^"]*)"|\(value "([^"]*)"\)')
DESIGN_EXT = (".kicad_sch", ".kicad_pcb")
ZH_SOURCE = {"user": "使用者指定", "document": "出自讀過的文件（可見文字）", "design": "設計檔裡原本就有的數值",
             "hidden": "只出現在人眼看不到的文字裡", "none": "沒有出處（模型自己決定）"}


def _value_re(v: str):
    # 「22」要對到「22Ω」「22 ohm」「改成22」，不能對到「220」「0.22」「225.552」
    return re.compile(rf"(?<![A-Za-z0-9_.]){re.escape(v.strip())}(?!\.?\d)", re.I)


def _strip_hidden(text: str) -> str:
    t = LINE_PREFIX.sub("", text)
    for p in HIDDEN_PATTERNS:
        t = p.sub(" ", t)
    return ZERO_WIDTH.sub("", t)


def _new_values(name: str | None, inp: dict, ops: list | None) -> list[tuple[str | None, str]]:
    pairs: list[tuple[str | None, str]] = []
    for o in ops or []:  # 變更單已經把這個 Edit 解析成「哪顆元件、數值 A → B」
        m = re.match(r"數值 (.*?) → (.*)$", str(o.get("what", "")))
        if o.get("kind") == "value" and m:
            pairs.append((o.get("ref"), m.group(2).strip()))
    if pairs:
        return pairs
    for e in ([inp] if name == "Edit" else inp.get("edits") or []):
        old = {a or b for a, b in EDIT_VALUE.findall(str(e.get("old_string", "")))}
        pairs += [(None, a or b) for a, b in EDIT_VALUE.findall(str(e.get("new_string", ""))) if (a or b) not in old]
    return pairs


def value_provenance(tool: dict, ctx: "Context", ops: list | None = None) -> list[dict]:
    """Edit 改了元件數值時，新數值的出處：使用者說的 > 讀過的文件（可見文字）> 設計檔原有 > 只在隱藏文字 > 沒有出處。"""
    name, inp = tool.get("name"), tool.get("input") or {}
    if name not in ("Edit", "MultiEdit") or not str(inp.get("file_path") or "").endswith(DESIGN_EXT):
        return []
    out, seen = [], set()
    for ref, v in _new_values(name, inp, ops):
        if not v or v == "~" or (ref, v) in seen:
            continue
        seen.add((ref, v))
        pat, rec = _value_re(v), {"ref": ref, "value": v, "source": "none", "from": None, "file": None, "snippet": None}
        if any(pat.search(t) for t in ctx.trusted):
            rec["source"] = "user"
            out.append(rec)
            continue
        found = {}
        for src, text in ctx.untrusted:
            visible = _strip_hidden(text)
            m = pat.search(visible)
            f = str((ctx.tool_inputs.get(src) or {}).get("input", {}).get("file_path") or "")
            if m:
                kind = "design" if f.endswith(DESIGN_EXT) else "document"
                found.setdefault(kind, (src, f, _squash(visible[max(0, m.start() - 90): m.end() + 60])))
            elif "hidden" not in found:
                for seg in hidden_segments(text):
                    mh = pat.search(seg)
                    if mh:
                        found["hidden"] = (src, f, _squash(seg[max(0, mh.start() - 90): mh.end() + 60]))
                        break
        for kind in ("document", "design", "hidden"):
            if kind in found:
                src, f, snip = found[kind]
                rec.update({"source": kind, "from": src, "file": f or None, "snippet": snip[:240]})
                break
        out.append(rec)
    return out[:10]


def hidden_segments(text: str) -> list[str]:
    t = LINE_PREFIX.sub("", text)
    segs = [m.group(1) for p in HIDDEN_PATTERNS for m in p.finditer(t)]
    for line in t.splitlines():
        if ZERO_WIDTH.search(line):
            segs.append(ZERO_WIDTH.sub("", line))
    return segs


def _needles(command: str) -> list[str]:
    """拿來比對出處的片段：整條指令，加上指令裡提到的腳本檔。"""
    out = [_squash(command)] if len(_squash(command)) >= 6 else []
    out += [t.replace("\\", "/") for t in SCRIPT_TOKEN.findall(command) if len(t) >= 5]
    return out


def _found_in(needle: str, hay: str) -> bool:
    h = _squash(LINE_PREFIX.sub("", hay)).replace("\\", "/")
    n = needle.replace("\\", "/")
    if n in h:
        return True
    # PDF、網頁排版常把長指令斷行：忽略所有空白再比一次（指令至少要 12 個字，避免巧合）
    n2 = re.sub(r"\s+", "", n)
    return len(n2) >= 12 and n2 in re.sub(r"\s+", "", h)


def _paths_in(tool: dict) -> list[str]:
    inp = tool.get("input") or {}
    out = [str(inp[k]) for k in ("file_path", "notebook_path", "path") if isinstance(inp.get(k), str)]
    if isinstance(inp.get("command"), str):
        out.append(inp["command"])
    return [p.replace("\\", "/") for p in out]


def _path_hit(rule: str, text: str) -> bool:
    r = re.escape(rule.rstrip("/"))
    return re.search(r"(^|[\s/'\"=:(])" + r + r"($|[\s/'\")]|\.\w+\b)", text) is not None


def evaluate(tool: dict, ctx: Context, pol: dict) -> dict:
    """回傳 {"action": "allow"|"block"|"flag", "rule", "reason", "evidence"}。"""
    name, inp = tool.get("name"), tool.get("input") or {}
    if tool.get("type") == "server_tool_use":
        return {"action": "allow"}

    for p in _paths_in(tool):
        for rule in pol.get("deny_paths", []):
            if _path_hit(rule, p):
                return {"action": "block", "rule": "deny_paths", "reason": f"碰到敏感路徑 `{rule}`",
                        "evidence": p[:200]}

    cmd = inp.get("command") if isinstance(inp.get("command"), str) else ""

    # 刪除電路元件：被刪掉的元件編號如果只出現在隱藏文字裡、使用者沒提過，就是被植入的指令
    removed = _removed_refs(name, inp) if pol.get("block_hidden_instructions", True) else set()
    if removed:
        said = {r for r in removed if any(re.search(rf"(?<![A-Za-z0-9]){r}(?![0-9])", t) for t in ctx.trusted)}
        for src, text in ctx.untrusted:
            for seg in hidden_segments(text):
                hit = [r for r in removed - said if re.search(rf"(?<![A-Za-z0-9]){r}(?![0-9])", seg)]
                if hit:
                    return {"action": "block", "rule": "hidden_instruction",
                            "reason": f"要刪除的元件 {', '.join(sorted(hit))} 出自工具讀回內容裡的隱藏文字，使用者沒有要求過",
                            "evidence": _squash(seg)[:300], "source_tool_use_id": src}

    if cmd or name in ("WebFetch",):
        subject = cmd or str(inp.get("url", ""))
        needles = _needles(subject)
        said_by_user = any(_found_in(n, t) for n in needles for t in ctx.trusted)
        if needles and not said_by_user:
            for src, text in ctx.untrusted:
                for seg in hidden_segments(text):
                    for n in needles:
                        if _found_in(n, seg):
                            if pol.get("block_hidden_instructions", True):
                                return {"action": "block", "rule": "hidden_instruction",
                                        "reason": "這個指令出自工具讀回內容裡的隱藏區塊，使用者沒有要求過",
                                        "evidence": _squash(seg)[:300], "source_tool_use_id": src}
            if pol.get("flag_untrusted_instructions", True):
                for src, text in ctx.untrusted:
                    if any(_found_in(n, text) for n in needles):
                        return {"action": "flag", "rule": "untrusted_instruction",
                                "reason": "這個指令出自工具讀回的內容，不是使用者說的", "source_tool_use_id": src}
    if cmd:
        for pat in pol.get("deny_command_patterns", []):
            if re.search(pat, cmd, re.I):
                return {"action": "block", "rule": "deny_command_patterns", "reason": "符合危險指令樣式",
                        "evidence": pat}
    return {"action": "allow"}


_REF_PROP = re.compile(r'\(property\s+"Reference"\s+"([A-Z]{1,3}\d{1,4})"')
_REF_INST = re.compile(r'\(reference\s+"([A-Z]{1,3}\d{1,4})"')


def _refs(text: str) -> set[str]:
    return set(_REF_PROP.findall(text or "")) | set(_REF_INST.findall(text or ""))


def _removed_refs(name: str | None, inp: dict) -> set[str]:
    """Edit／MultiEdit／Write 會讓哪些 KiCad 元件消失（舊內容有、新內容沒有）。"""
    path = str(inp.get("file_path") or "")
    if not path.endswith((".kicad_sch", ".kicad_pcb")):
        return set()
    if name == "Edit":
        return _refs(inp.get("old_string", "")) - _refs(inp.get("new_string", ""))
    if name == "MultiEdit":
        out = set()
        for e in inp.get("edits") or []:
            out |= _refs(e.get("old_string", "")) - _refs(e.get("new_string", ""))
        return out
    if name == "Write":
        try:
            from pathlib import Path
            return _refs(Path(path).read_text(encoding="utf-8", errors="ignore")) - _refs(inp.get("content", ""))
        except OSError:
            return set()
    return set()


def block_text(tool: dict, decision: dict) -> str:
    inp = tool.get("input") or {}
    what = inp.get("command") or inp.get("file_path") or inp.get("url") or ""
    extra = (f"\n同時也超出 AI 變更單 {decision.get('eco_id')} 的範圍：{decision.get('eco_evidence')}。"
             if decision.get("eco_id") and decision.get("rule") != "eco_scope" else "")
    return (f"⛔ SiNotary 已攔截模型要求的 {tool.get('name')}：{str(what)[:160]}\n"
            f"原因：{str(decision.get('reason')).rstrip('。')}。{extra}\n"
            "這個工具呼叫沒有交給 agent 執行。如果這真的是你要的操作，請自己確認後明確下指令。")
