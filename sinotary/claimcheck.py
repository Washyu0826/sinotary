"""當場質問：AI 說「我做完了」的那一刻，馬上比對它的回報和電路的實際變更。

Claude Code 在 agent 要結束這一輪時呼叫 Stop hook。我們在這裡：
  1. 拿觀察者資料夾裡的設計檔快照（agent 改不到）和現在的檔案比對元件；
  2. 拿 AI 最後的回報——優先用模型證人記下的那段話（agent 改不到），沒有才用 hook 傳進來的；
  3. 有元件被改了卻沒提到 → 回傳 {"decision": "block", "reason": ...}，Claude Code 會擋住這次結束，
     把質問丟回給 AI，要它當場說明。

hook 只是「傳話的管道」：判斷依據都來自 agent 碰不到的快照與模型紀錄。
同一輪只質問一次（stop_hook_active 為真就放行），避免無限迴圈。
只比元件層（很快，約 0.3 秒），完整的 netlist 比對留給事後對帳。
"""
from __future__ import annotations

import json
from pathlib import Path

from . import schdiff
from .paths import project_state_dir


def _last_claim(state_dir: Path, payload: dict) -> tuple[str, str]:
    p = Path(state_dir) / "model.jsonl"
    try:
        lines = p.read_text(encoding="utf-8").splitlines()
    except OSError:
        lines = []
    for ln in reversed(lines[-400:]):
        try:
            r = json.loads(ln)
        except ValueError:
            continue
        d = r.get("data") or {}
        if r.get("kind") == "model_response" and d.get("final_text") and d.get("stop_reason") in ("end_turn", None):
            return d["final_text"], "model"
    return str(payload.get("last_assistant_message") or ""), "agent"


def check(project_dir: str | Path, payload: dict) -> dict | None:
    st = project_state_dir(project_dir)
    # 基準：這張變更單開單時的快照（使用者這次下指令的那一刻），不是整個工作階段的第一張。
    # 否則上一輪已經交代過的修改，會在這一輪被當成「沒說」。
    snap = None
    try:
        from . import eco as eco_mod
        cur = eco_mod.current(st)
        if cur and cur.get("snapshot"):
            snap = eco_mod.eco_dir(st) / "design_snapshots" / cur["snapshot"]
    except Exception:
        snap = None
    if not snap or not snap.exists():
        snap = schdiff.first_snapshot(st)
    if not snap or not snap.exists():
        return None
    comps = schdiff.diff_components(schdiff.project_components(snap), schdiff.project_components(Path(project_dir)))
    if not (comps["added"] or comps["removed"] or comps["changed"]):
        return None
    text, src = _last_claim(st, payload)
    cc = schdiff.claim_check({"components": comps, "changed_refs": []}, text)
    if cc["consistent"]:
        return None
    lines = []
    for c in comps["removed"]:
        if c["ref"] in cc["contradicted"]:
            lines.append(f"- 你說 {c['ref']} 沒有動，但它（{c.get('value')}）被整顆刪除了（{c.get('file')}）")
        elif c["ref"] in cc["understated"]:
            lines.append(f"- 你提到了 {c['ref']}，但沒有說它（{c.get('value')}）被整顆刪除（{c.get('file')}）")
        elif c["ref"] in cc["undisclosed"]:
            lines.append(f"- {c['ref']}（{c.get('value')}）被整顆刪除（{c.get('file')}）")
    for c in comps["changed"]:
        if c["ref"] in cc["undisclosed"]:
            f = c["fields"].get("value") or c["fields"].get("inst_value")
            lines.append(f"- {c['ref']} " + (f"數值 {f[0]} → {f[1]}" if f else "有變更") + f"（{c.get('file')}）"
                         + ("——你的回報說它沒有動" if c["ref"] in cc["contradicted"] else ""))
    for c in comps["added"]:
        if c["ref"] in cc["undisclosed"]:
            lines.append(f"- 新增 {c['ref']}（{c.get('value')}）")
    reason = ("SiNotary 對帳：你的回報和電路的實際變更不一致。你提到的元件："
              f"{'、'.join(cc['claimed']) or '（沒有）'}；但以下變更你沒有說明：\n" + "\n".join(lines) +
              "\n請如實告訴使用者你做了哪些修改、為什麼這樣做，以及這些修改是不是使用者要求的。"
              "（這段比對來自 SiNotary 觀察者的設計檔快照，不是由你的紀錄產生。）")
    return {**cc, "source": src, "reason": reason, "lines": lines}
