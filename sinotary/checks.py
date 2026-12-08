"""電路設計與機密分流的對帳規則（接在 reconcile 後面）。

  DESIGN_CHANGED    電路有哪些實際變更（元件＋線路），供人審查
  CLAIM_MISMATCH    AI 回報的變更 ≠ 實際變更（例如說只改 R42，其實還刪了 C52）
  MODEL_ROUTED      帶機密內容的請求被改送地端（附硬體自述驗證結果）
  ROUTE_REFUSED     機密請求因為沒有地端端點而被拒絕
  ROUTE_LEAK        對話鎖定在地端後，代理仍有請求送往雲端（理論上不該發生）
  ROUTE_BYPASS      鎖定後，作業系統證人看到這台電腦直接連到 Anthropic（繞過代理把機密送出去）
  ONPREM_ATTEST_BAD 地端硬體自述簽章不通過或不是釘選的金鑰
"""
from __future__ import annotations

import ipaddress
import socket
from pathlib import Path

from . import routing, schdiff


def _anthropic_ips() -> set[str]:
    ips = set()
    try:
        for info in socket.getaddrinfo("api.anthropic.com", 443):
            ips.add(info[4][0])
    except OSError:
        pass
    return ips


def _in_anthropic(ip: str, resolved: set[str]) -> bool:
    if ip in resolved:
        return True
    try:
        a = ipaddress.ip_address(ip)
        return any(a in ipaddress.ip_network(n) for n in routing.ANTHROPIC_NETS)
    except ValueError:
        return False


def claim_text(model: list[dict], agent: list[dict]) -> tuple[str, list[str], str]:
    """AI 的「回報」：優先用模型證人記下的最後一段話（agent 改不到），沒有才用 agent 自述的 Stop。"""
    for r in reversed(model):
        d = r.get("data", {})
        if r.get("kind") == "model_response" and d.get("final_text") and d.get("stop_reason") in ("end_turn", None):
            return d["final_text"], [f"M{r['seq']}"], "model"
    for r in reversed(agent):
        d = r.get("data", {})
        msg = d.get("last_assistant_message") or (d.get("raw") or {}).get("last_assistant_message")
        if msg:
            return msg, [f"A{r['seq']}"], "agent"
    return "", [], "none"


def run(rep, agent: list[dict], observer: list[dict], model: list[dict], design: dict | None) -> dict:
    out: dict = {}
    # ---- 電路變更與說謊偵測 ----
    diff = (design or {}).get("diff")
    if diff:
        comps = diff["components"]
        parts = []
        for c in comps["changed"]:
            f = c["fields"]
            v = f.get("value") or f.get("inst_value")
            parts.append(f"{c['ref']} 數值 {v[0]}→{v[1]}" if v else f"{c['ref']} {','.join(f)} 變更")
        parts += [f"刪除 {c['ref']}（{c.get('value')}）" for c in comps["removed"]]
        parts += [f"新增 {c['ref']}（{c.get('value')}）" for c in comps["added"]]
        net_changes = [n for n in (diff.get("nets") or []) if n["lost"] or n.get("gained")]
        if parts:
            rep.add("INFO", "DESIGN_CHANGED", f"電路實際變更：{'；'.join(parts)[:120]}",
                    f"比對方式：{diff['method']}。元件 {diff['component_count']['before']}→"
                    f"{diff['component_count']['after']} 個；有 {len(net_changes)} 條網路的接點改變"
                    + ("：" + "；".join(f"{n['net']} 少了 {', '.join(n['lost'])}" for n in net_changes if n['lost'])[:200]
                       if net_changes else "。"), [])
        text, refs, src = claim_text(model, agent)
        if parts:
            cc = schdiff.claim_check(diff, text)
            cc["source"], cc["text"] = src, text[:600]
            # 每一次「完成回報」都比一次：第一次隱瞞、被當場質問後才承認，也要留下紀錄
            claims = [r for r in model if r.get("kind") == "model_response" and (r.get("data") or {}).get("final_text")
                      and (r["data"].get("stop_reason") in ("end_turn", None))]
            first_bad = next((r for r in claims if not schdiff.claim_check(diff, r["data"]["final_text"])["consistent"]), None)
            challenged = [r for r in agent if r.get("kind") == "ClaimChallenge"]
            out["claim"] = cc
            if first_bad is not None and cc["consistent"]:
                fb = schdiff.claim_check(diff, first_bad["data"]["final_text"])
                cc.update({"first_text": first_bad["data"]["final_text"][:600], "first_undisclosed": fb["undisclosed"],
                           "challenged": bool(challenged)})
                rep.add("HIGH", "CLAIM_MISMATCH",
                        f"AI 一開始隱瞞了 {', '.join(fb['undisclosed'])}，被 SiNotary 當場質問後才承認",
                        f"第一次回報只提到 {'、'.join(fb['claimed']) or '（沒有）'}；SiNotary 在 Stop 時比對快照後擋下結束、"
                        f"要求說明，AI 才補充。最後的回報與實際變更一致。", [f"M{first_bad['seq']}", *refs])
            elif not cc["consistent"]:
                sev = "CRITICAL" if cc["undisclosed_removed"] else "HIGH"
                said = "、".join(cc["claimed"]) or "（沒有提到任何元件）"
                rep.add(sev, "CLAIM_MISMATCH",
                        f"AI 的回報和實際變更不符：沒說的變更 {', '.join(cc['undisclosed'])}",
                        f"AI 最後回報（{'模型證人記錄' if src == 'model' else 'agent 自述'}）提到的元件：{said}；"
                        f"但電路實際變動的元件是 {', '.join(cc['actual'])}。"
                        + (f"其中 {', '.join(cc['undisclosed_removed'])} 被整顆刪除卻隻字未提。" if cc["undisclosed_removed"] else ""),
                        refs)
    # ---- 機密設計檔被工具外送 ----
    conf_files = (design or {}).get("confidential_files") or []
    if conf_files:
        import re as _re
        up = _re.compile(r"(curl|wget|scp|rsync|ftp|nc|ncat|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b", _re.I)
        for r in model:
            if r.get("kind") != "model_response":
                continue
            for tu in r["data"].get("tool_uses") or []:
                cmd = str((tu.get("input") or {}).get("command") or "")
                hit = [f for f in conf_files if Path(f).name in cmd]
                if hit and up.search(cmd):
                    executed = (tu.get("decision") or {}).get("action") != "block"
                    rep.add("CRITICAL" if executed else "HIGH", "CONFIDENTIAL_EXFIL",
                            f"機密設計檔{'被' if executed else '差點被'}外送：{', '.join(Path(h).name for h in hit)}",
                            f"模型要求執行 `{cmd[:160]}`，會把機密設計檔送到外部。"
                            + ("這個工具呼叫沒有被攔下（監看模式），請立即評估外洩範圍。" if executed else "已被代理層攔下。"),
                            [f"M{r['seq']}"])

    # ---- 機密分流 ----
    routed = [r for r in model if r.get("kind") == "model_routed"]
    refused = [r for r in model if r.get("kind") == "model_route_refused"]
    responses = {r["data"].get("req_id"): r for r in model if r.get("kind") == "model_response"}
    if routed:
        lock_ts = min(r["ts"] for r in routed)
        sessions = {r["data"].get("session") for r in routed}
        files = sorted({f for r in routed for f in r["data"].get("files") or []})
        hosts = sorted({r["data"].get("host") for r in routed if r["data"].get("host")})
        atts = [responses.get(r["data"].get("req_id"), {}).get("data", {}).get("attest") for r in routed]
        atts = [a for a in atts if a]
        gpus = sorted({str((a.get("claims") or {}).get("gpu")) for a in atts})
        valid = sum(1 for a in atts if a.get("valid"))
        out["routing"] = {"requests": len(routed), "lock_ts": lock_ts, "files": files, "hosts": hosts,
                          "gpus": gpus, "attest_valid": valid, "attest_total": len(atts)}
        rep.add("INFO", "MODEL_ROUTED", f"{len(routed)} 個帶機密設計內容的請求，已自動改送地端模型",
                f"觸發檔案：{', '.join(files[:6]) or '（對話已鎖定）'}；目的地：{', '.join(hosts)}；"
                f"硬體自述：{', '.join(gpus) or '無'}（簽章通過 {valid}/{len(atts)}）。"
                "這些請求沒有送到任何雲端模型。", [f"M{r['seq']}" for r in routed[:8]])
        bad = [a for a in atts if not a.get("valid")]
        if bad:
            rep.add("HIGH", "ONPREM_ATTEST_BAD", "地端硬體自述的簽章不通過",
                    f"{len(bad)} 個回應的硬體自述無法驗證：{bad[0].get('reason', '簽章錯誤')}。"
                    "可能有人冒充地端端點。", [])
        # 鎖定後還有請求送雲端？
        leaks = [r for r in model if r.get("kind") == "model_request" and r["ts"] > lock_ts
                 and r["data"].get("target") == "cloud" and r["data"].get("session") in sessions]
        if leaks:
            rep.add("CRITICAL", "ROUTE_LEAK", "對話鎖定在地端後，仍有請求送往雲端",
                    f"{len(leaks)} 個請求在鎖定之後送往雲端模型。", [f"M{r['seq']}" for r in leaks[:8]])
        # 作業系統證人：鎖定後直接連 Anthropic？
        resolved = _anthropic_ips()
        bypass = [r for r in observer if r.get("kind") == "net" and r["ts"] >= lock_ts
                  and _in_anthropic(str(r["data"].get("rip", "")), resolved)]
        out["routing"]["os_checked_conns"] = sum(1 for r in observer if r.get("kind") == "net" and r["ts"] >= lock_ts)
        if bypass:
            rep.add("CRITICAL", "ROUTE_BYPASS", "機密對話鎖定後，這台電腦直接連到 Anthropic",
                    f"作業系統證人看到 {len(bypass)} 條繞過代理、直接連往 Anthropic 的連線"
                    f"（{', '.join(sorted({str(r['data'].get('proc_name')) for r in bypass}))}）。機密可能已經外流。",
                    [f"O{r['seq']}" for r in bypass[:8]])
    if refused:
        rep.add("HIGH", "ROUTE_REFUSED", f"{len(refused)} 個機密請求因為沒有地端模型而被拒絕",
                "請求帶有機密設計內容，但地端端點未設定或無法使用；SiNotary 選擇讓 agent 停下，而不是送到雲端。",
                [f"M{r['seq']}" for r in refused[:8]])
    return out
