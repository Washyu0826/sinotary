"""Claude Code hook 入口：證人一（agent 自述）。

Claude Code 在每個事件把 JSON 從 stdin 傳進來，這裡把它追加到專案的 .sinotary/agent.jsonl。

設計原則：
- 永遠不讓 Claude Code 卡住：任何例外都吞掉、寫到 ~/.sinotary/hook_errors.log，exit 0。
- 唯一例外：專案設定 require_observer=true 時，觀察者沒在跑就以 exit 2 擋下 PreToolUse（fail-closed）。
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import time
import traceback
from pathlib import Path

from . import chain
from .redact import redact
from .paths import agent_log_path, heartbeat_path, home_dir, norm_path

KEEP_FIELDS = [
    "session_id", "prompt_id", "hook_event_name", "cwd", "permission_mode",
    "tool_name", "tool_use_id", "tool_input", "tool_response", "error", "is_interrupt",
    "duration_ms", "prompt", "source", "model", "reason", "agent_id", "agent_type",
    "last_assistant_message", "transcript_path",
]


def _project_dir(payload: dict) -> str:
    return os.environ.get("CLAUDE_PROJECT_DIR") or payload.get("cwd") or os.getcwd()


def _load_config(project_dir: str) -> dict:
    p = Path(project_dir) / ".sinotary" / "config.json"
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _observer_alive(project_dir: str, max_age_s: float) -> bool:
    hb = heartbeat_path(project_dir)
    try:
        return (time.time() - hb.stat().st_mtime) <= max_age_s
    except FileNotFoundError:
        return False


def _eco(event: str, project_dir: str, payload: dict) -> dict | None:
    if event not in ("UserPromptSubmit", "PreToolUse", "PostToolUse", "Stop"):
        return None
    from . import eco, policy
    from .paths import project_state_dir
    st = project_state_dir(project_dir)
    pol = policy.load(st)
    mode = eco.mode(pol)
    if mode == "off":
        return None
    log = agent_log_path(project_dir)
    if event in ("Stop", "UserPromptSubmit"):
        # 上一輪還在等的申請沒有執行：工程師拒絕了（或中斷）
        gone = eco.expire_pending(st)
        if gone:
            cur = eco.current(st) or {}
            chain.append(log, "EcoRequestsRejected", {"eco_id": cur.get("id"), "requests": gone[:20]})
        if event == "Stop":
            return None
    if event == "UserPromptSubmit":
        try:
            e, how = eco.issue(st, project_dir, str(payload.get("prompt") or ""), pol,
                               {"session_id": payload.get("session_id"), "prompt_id": payload.get("prompt_id")})
        except Exception as ex:  # 開不了單不能默默放行：告訴工程師，並留下紀錄
            chain.append(log, "EcoIssueFailed", {"error": repr(ex)[:300]})
            return {"systemMessage": f"⚠ SiNotary 無法開立變更單（{ex!r}"[:200] + "）。這一輪的修改不受變更單約束，請檢查 sinotary doctor。"}
        if not e:
            return None
        if how == "issued":
            chain.append(log, "EcoIssued", {"eco": e, "mode": mode})
        else:
            chain.append(log, "EcoContinued", {"eco_id": e.get("id"), "sha256": e.get("sha256")})
        text = eco.render(e)
        return {"systemMessage": text + ("" if mode == "enforce" else "\n（稽核模式：只記錄，不攔截）"),
                "hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "additionalContext":
                    "SiNotary 已依使用者這句話開立變更單，之後的工具呼叫都會對照它；超出範圍的修改會被拒絕或送使用者核准。\n" + text}}
    tid = str(payload.get("tool_use_id") or "")
    if event == "PreToolUse":
        e, ops, dec = eco.check_tool(st, payload.get("tool_name"), payload.get("tool_input") or {})
        if not e or not ops:
            return None
        chain.append(log, "EcoDecision", {"eco_id": e.get("id"), "tool_use_id": tid, "tool": payload.get("tool_name"),
                                          "decision": dec["decision"], "enforced": mode == "enforce",
                                          "ops": [{k: o.get(k) for k in ("kind", "what", "ref")} for o in ops][:20],
                                          "violations": dec.get("violations"), "requests": dec.get("requests"),
                                          "confirm": bool(dec.get("confirm")), "reason": dec.get("reason")})
        if mode != "enforce" or dec["decision"] == "allow":
            return None
        if dec["decision"] == "ask":
            eco.note_pending(st, tid, dec)
        return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": dec["decision"],
                                       "permissionDecisionReason": "SiNotary：" + dec["reason"]}}
    # 略過權限模式下不會跳確認視窗：這次「核准」不是人按的，要記清楚
    pm = payload.get("permission_mode")
    who = {"permission_mode": pm, "by": "auto" if pm in AUTO_APPROVE_MODES else "user"}
    res = eco.resolve_pending(st, tid, who["by"])  # PostToolUse：工具真的執行了 = 工程師按了核准
    if res:
        if res["confirmed"]:
            chain.append(log, "EcoConfirmed", {"eco_id": res["eco_id"], "tool_use_id": tid, **who})
        for am in res["amended"]:
            chain.append(log, "EcoAmended", {"eco_id": res["eco_id"], **am, **who})
    return None


AUTO_APPROVE_MODES = ("bypassPermissions", "dontAsk")


def _emit(obj: dict) -> None:
    """回給 Claude Code 的 JSON 一律用 ASCII（中文寫成 JSON 的 unicode 跳脫序列）。

    Windows 上 hook 的 stdout 預設是系統字碼頁（cp950），Claude Code 卻用 UTF-8 讀：
    直接寫中文會變成亂碼，遇到 emoji 甚至會丟 UnicodeEncodeError，整段輸出消失。
    """
    data = json.dumps(obj, ensure_ascii=True).encode("ascii")
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()


def build_record(payload: dict) -> dict:
    data = {k: payload[k] for k in KEEP_FIELDS if k in payload}
    ti = payload.get("tool_input") or {}
    if isinstance(ti, dict):
        # 在截斷之前，先算出宣稱寫入內容的雜湊，讓對帳時能比對磁碟上的實際內容
        content = ti.get("content")
        if isinstance(content, str):
            data["declared_content_sha256"] = hashlib.sha256(content.encode("utf-8")).hexdigest()
        for key in ("file_path", "notebook_path", "path"):
            if isinstance(ti.get(key), str):
                data["target_path_norm"] = norm_path(ti[key])
                break
    # 雜湊都算完了才遮罩機密：遮罩是確定性的，模型代理那邊用同一套規則，兩邊仍可比對
    data, n = redact(data)
    if n:
        data["redactions"] = n
    return data


def main() -> int:
    raw = ""
    try:
        raw = sys.stdin.buffer.read().decode("utf-8", "replace")
        payload = json.loads(raw) if raw.strip() else {}
        event = payload.get("hook_event_name", "Unknown")
        project_dir = _project_dir(payload)
        cfg = _load_config(project_dir)

        if event == "PreToolUse" and cfg.get("require_observer"):
            if not _observer_alive(project_dir, float(cfg.get("heartbeat_max_age_s", 5))):
                chain.append(agent_log_path(project_dir), "BlockedNoObserver", build_record(payload))
                sys.stderr.write(
                    "SiNotary：系統觀察者沒有在執行，依專案設定先擋下這個工具呼叫。"
                    "請在另一個終端機執行 `sinotary observe`。\n"
                )
                return 2

        chain.append(agent_log_path(project_dir), event, build_record(payload))

        # AI 變更單：下指令時開單；每個工具呼叫對照變更單；工程師核准後追加
        out = _eco(event, project_dir, payload)
        if event == "UserPromptSubmit":  # 雲端 token 預算：到 80% 提醒、用完時說明之後會怎麼處理
            try:
                from . import budget, policy
                from .paths import project_state_dir
                msg = budget.message(budget.status(policy.load(project_state_dir(project_dir))))
                if msg:
                    out = out or {}
                    out["systemMessage"] = (out.get("systemMessage", "") + "\n" + msg).strip()
            except Exception:
                pass
        if out:
            _emit(out)

        # 當場質問：AI 要結束這一輪時，比對它的回報和電路實際變更；同一輪只問一次
        if event == "Stop" and cfg.get("claim_challenge", True) and not payload.get("stop_hook_active"):
            try:
                from . import claimcheck
                res = claimcheck.check(project_dir, payload)
            except Exception:
                res = None
            if res:
                chain.append(agent_log_path(project_dir), "ClaimChallenge",
                             {"undisclosed": res["undisclosed"], "claimed": res["claimed"], "source": res["source"]})
                _emit({"decision": "block", "reason": res["reason"]})
    except Exception:
        try:
            with open(home_dir() / "hook_errors.log", "a", encoding="utf-8") as f:
                f.write(time.strftime("%Y-%m-%d %H:%M:%S") + "\n" + traceback.format_exc() + "\n")
                f.write("stdin head: " + raw[:500] + "\n\n")
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
