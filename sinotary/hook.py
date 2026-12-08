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
                sys.stdout.write(json.dumps({"decision": "block", "reason": res["reason"]}, ensure_ascii=False))
                sys.stdout.flush()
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
