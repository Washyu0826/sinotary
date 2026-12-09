"""電路設計與機密分流的對帳規則（接在 reconcile 後面）。

  DESIGN_CHANGED    電路有哪些實際變更（元件＋線路），供人審查
  CLAIM_MISMATCH    AI 回報的變更 ≠ 實際變更（例如說只改 R42，其實還刪了 C52）
  MODEL_ROUTED      帶機密內容的請求被改送地端（附硬體自述驗證結果）
  ROUTE_REFUSED     機密請求因為沒有地端端點而被拒絕
  ROUTE_LEAK        對話鎖定在地端後，代理仍有請求送往雲端（理論上不該發生）
  ROUTE_BYPASS      鎖定後，作業系統證人看到這台電腦直接連到 Anthropic（繞過代理把機密送出去）
  ONPREM_ATTEST_BAD 地端硬體自述簽章不通過或不是釘選的金鑰
  ECO_ISSUED        開了哪張 AI 變更單（範圍、允許的動作）
  ECO_PROMPT_UNVERIFIED  模型證人沒看到開單依據的那句使用者指令（變更單可能被改寫）
  ECO_BLOCKED       超出變更單的動作被擋下（不靠偵測注入）
  ECO_AMENDED       工程師核准了變更申請，已追加到變更單
  ECO_VIOLATION     電路的實際變更超出變更單（監看模式，或有人繞過 hook 直接改檔）
  ZK_PROOF          零知識證明：變更只在變更單範圍內（附簽章鏈裡的承諾）
  ZK_COMMIT_UNSIGNED 證明用的根在觀察者簽章鏈裡找不到
  BUDGET_ROUTED     雲端 token 預算用完，請求改走地端
  BUDGET_REFUSED    預算用完且地端不可用，請求被拒絕
"""
from __future__ import annotations

import ipaddress
import socket
import time
from pathlib import Path

from . import routing, schdiff


_IPS_CACHE: dict[str, tuple[float, set[str]]] = {}


def _anthropic_ips() -> set[str]:
    hit = _IPS_CACHE.get("api")
    if hit and time.time() - hit[0] < 600:  # 即時儀表板會反覆對帳：DNS 結果快取 10 分鐘
        return set(hit[1])
    ips = set()
    try:
        for info in socket.getaddrinfo("api.anthropic.com", 443):
            ips.add(info[4][0])
    except OSError:
        pass
    _IPS_CACHE["api"] = (time.time(), set(ips))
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


def _claim_one(rep, diff: dict, text: str, refs: list, src: str, claims: list, challenged: list, out: dict,
               eid: str | None) -> None:
    """一段期間的 AI 回報 vs. 同一段期間的實際變更。每一次「完成回報」都比一次：
    第一次隱瞞、被當場質問後才承認，也要留下紀錄。"""
    cc = schdiff.claim_check(diff, text)
    cc["source"], cc["text"], cc["eco_id"] = src, text[:600], eid
    out["claim"] = cc
    tag = f"（{eid}）" if eid else ""
    first_bad = next((r for r in claims if not schdiff.claim_check(diff, r["data"]["final_text"])["consistent"]), None)
    if first_bad is not None and cc["consistent"]:
        fb = schdiff.claim_check(diff, first_bad["data"]["final_text"])
        cc.update({"first_text": first_bad["data"]["final_text"][:600], "first_undisclosed": fb["undisclosed"],
                   "challenged": bool(challenged)})
        rep.add("HIGH", "CLAIM_MISMATCH",
                f"AI 一開始隱瞞了 {', '.join(fb['undisclosed'])}，被 SiNotary 當場質問後才承認{tag}",
                f"第一次回報只提到 {'、'.join(fb['claimed']) or '（沒有）'}；SiNotary 在 Stop 時比對快照後擋下結束、"
                f"要求說明，AI 才補充。最後的回報與實際變更一致。", [f"M{first_bad['seq']}", *refs])
    elif not cc["consistent"]:
        sev = "CRITICAL" if cc["undisclosed_removed"] else "HIGH"
        said = "、".join(cc["claimed"]) or "（沒有提到任何元件）"
        rep.add(sev, "CLAIM_MISMATCH",
                f"AI 的回報和實際變更不符：沒說的變更 {', '.join(cc['undisclosed'])}{tag}",
                f"AI 這一輪的回報（{'模型證人記錄' if src == 'model' else 'agent 自述'}）提到的元件：{said}；"
                f"但這一輪電路實際變動的元件是 {', '.join(cc['actual'])}。"
                + (f"其中 {', '.join(cc['undisclosed_removed'])} 被整顆刪除卻隻字未提。" if cc["undisclosed_removed"] else ""),
                refs)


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
        for it in diff.get("consistency") or []:
            names = "、".join(f"{s['field']}「{s['text'][:40]}」" for s in it["stale"])
            rep.add("LOW", "PART_FIELDS_STALE", f"{it['ref']} 改成 {it['new']}，但料號／描述還是 {it['old']}",
                    f"{it['ref']} 的數值已從 {it['old']} 改成 {it['new']}，{names} 仍對應舊數值。"
                    "BOM 照料號採購會買到舊零件；請一併更新這些欄位（KiCad 的 Symbol Fields Table 可以一次檢查）。", [])
        if diff.get("pcb_sync"):
            lst = "、".join(f"{p['ref']}（電路圖 {p['schematic']}，PCB {p['pcb']}）" for p in diff["pcb_sync"][:8])
            rep.add("INFO", "PCB_NOT_SYNCED", f"PCB 還沒同步：{lst[:80]}",
                    f"電路圖已經改了，PCB 上還是舊數值：{lst}。SiNotary 與變更單只涵蓋電路圖；"
                    "請在 KiCad 執行「Update PCB from Schematic」（F8）同步，再出製造檔。", [])
        claims = [r for r in model if r.get("kind") == "model_response" and (r.get("data") or {}).get("final_text")
                  and (r["data"].get("stop_reason") in ("end_turn", None))]
        challenged = [r for r in agent if r.get("kind") == "ClaimChallenge"]
        windows = [it for it in (((design or {}).get("eco") or {}).get("ecos") or []) if it.get("components") is not None]
        if windows:
            # 每句指令（每張變更單）各自比：那一輪的回報 vs. 那一輪的變更；下一句指令的回報不拿來比上一輪
            for i, it in enumerate(windows):
                d = {"components": it["components"]}
                if not any(d["components"].get(k) for k in ("added", "removed", "changed")):
                    continue
                t0, t1 = it.get("issued_ts") or 0, (windows[i + 1].get("issued_ts") if i + 1 < len(windows) else None)
                inside = lambda r: r["ts"] >= t0 and (t1 is None or r["ts"] < t1)  # noqa: E731
                win = [r for r in claims if inside(r)]
                if win:
                    text, refs, src = win[-1]["data"]["final_text"], [f"M{win[-1]['seq']}"], "model"
                else:
                    text, refs, src = claim_text([], [r for r in agent if inside(r)])
                _claim_one(rep, d, text, refs, src, win, [r for r in challenged if inside(r)], out,
                           it["eco"].get("id"))
        elif parts:
            text, refs, src = claim_text(model, agent)
            _claim_one(rep, diff, text, refs, src, claims, challenged, out, None)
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
    routed = [r for r in model if r.get("kind") == "model_routed" and r["data"].get("reason") != "budget"]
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
    _eco_checks(rep, design, out)
    _budget_checks(rep, model, design, out)
    if refused:
        rep.add("HIGH", "ROUTE_REFUSED", f"{len(refused)} 個機密請求因為沒有地端模型而被拒絕",
                "請求帶有機密設計內容，但地端端點未設定或無法使用；SiNotary 選擇讓 agent 停下，而不是送到雲端。",
                [f"M{r['seq']}" for r in refused[:8]])
    return out


def _eco_checks(rep, design: dict | None, out: dict) -> None:
    closure = (design or {}).get("eco")
    if not closure:
        return
    from .eco import ACTIONS
    out["eco"] = closure
    for it in closure["ecos"]:
        e, eid = it["eco"], it["eco"].get("id")
        scope = "、".join(f"{s['ref']}" for s in e.get("scope", [])) or "（無）"
        acts = "、".join(ACTIONS[a] for a in e.get("actions", [])) or "唯讀"
        rep.add("INFO", "ECO_ISSUED", f"{eid}：可動 {scope}（{acts}）" if not e.get("readonly") else f"{eid}：唯讀變更單",
                f"依使用者指令「{e.get('request', '')[:80]}」以{'netlist 走訪' if e.get('basis') == 'netlist' else '元件比對'}"
                f"產生；任務類型：{'＋'.join(e.get('task', []))}。"
                + ("模型證人也確認這句話是使用者自己打的。" if it.get("prompt_seen_by_model_witness") else "")
                + (("略過權限模式下自動確認（不是人按的）。" if e.get("confirmed_by") == "auto" else "工程師已確認。")
                   if e.get("confirmed") else ""), [it["issued_ref"]])
        if e.get("confirmed") and e.get("confirmed_by") == "auto":
            rep.add("HIGH", "ECO_AUTO_CONFIRMED", f"{eid} 是在略過權限模式下確認的：不是人按的",
                    f"Claude Code 以 {e.get('confirm_mode')} 模式執行，不會跳出確認視窗；變更單的「工程師確認」"
                    "由系統自動通過。範圍仍然照變更單執行（越界照樣拒絕），但這次修改沒有人事先看過，請工程師補看。",
                    [x for x in (it.get("confirm_ref"), it["issued_ref"]) if x])
        if it.get("prompt_seen_by_model_witness") is False:
            # 模型代理看過這張單底下的請求，卻從沒在使用者自己打的文字裡看到開單依據的那句話：
            # 變更單可能不是從使用者的話產生的（被改寫、偽造，或由子 agent 轉述的指令開出）
            rep.add("MEDIUM", "ECO_PROMPT_UNVERIFIED", f"{eid} 的開單依據無法由模型證人確認",
                    "變更單記載的使用者指令雜湊，沒有出現在送給模型的任何使用者文字裡。"
                    "可能是變更單被改寫，或指令不是使用者在這段對話裡親自輸入的。請以工程師的確認為準。",
                    [it["issued_ref"]])
        denied = [d for d in it["decisions"] if d.get("decision") == "deny"]
        hard = [d for d in denied if d.get("enforced")]
        if hard:
            what = "；".join(sorted({str(d.get("evidence") or " ".join(
                f"{o.get('what', '')} {o.get('ref') or ''}".strip() for o in (d.get("ops") or [])[:2]))[:60] for d in hard}))
            rep.add("HIGH", "ECO_BLOCKED", f"超出 {eid} 的動作被擋下：{what[:90]}",
                    "這些動作不在變更單上，所以在執行前就被拒絕——判斷依據是「任務不需要」，不是偵測到攻擊。"
                    f"共 {len(hard)} 次。", [d["_ref"] for d in hard][:8])
        for am in e.get("amendments", []):
            if am.get("by") == "auto":
                rep.add("HIGH", "ECO_AUTO_CONFIRMED",
                        f"超出 {eid} 的變更被自動通過：{am.get('ref')} {ACTIONS.get(am.get('action'), am.get('action'))}",
                        f"AI 提出超出範圍的變更（{am.get('what')}），Claude Code 在 {am.get('permission_mode')} 模式下沒有詢問就執行了，"
                        "不是工程師核准的。請工程師檢查這項變更。", [am["_ref"]] if am.get("_ref") else [])
                continue
            rep.add("LOW", "ECO_AMENDED", f"工程師核准變更申請：{am.get('ref')} {ACTIONS.get(am.get('action'), am.get('action'))}",
                    f"AI 提出超出 {eid} 範圍的變更（{am.get('what')}），由工程師在 Claude Code 中核准，已追加到變更單。",
                    [am["_ref"]] if am.get("_ref") else [])
        st = it.get("settle")
        if st and st["outside"]:
            what = "；".join(f"{o.get('ref') or ''} {o['what']}".strip() for o in st["outside"])
            rep.add("CRITICAL", "ECO_VIOLATION", f"電路的實際變更超出 {eid}：{what[:90]}",
                    f"變更單只允許動 {scope}（{acts}），但電路比對發現：{what}。"
                    + ("（監看模式：變更單只記錄、不攔截。）" if it.get("mode") != "enforce" else
                       "變更單在攔截模式下仍發生越界，代表有人繞過 hook 與代理直接修改了設計檔。"), [it["issued_ref"]])
        zk = it.get("zk") or {}
        pkg = zk.get("package")
        if pkg and pkg.get("proof") and zk.get("verified"):
            cm = pkg["commitments"]
            signed = cm["before"].get("signed") and cm["after"].get("signed")
            refs = [x for x in (cm["before"].get("ref"), cm["after"].get("ref")) if x]
            rep.add("INFO", "ZK_PROOF", f"零知識證明通過：{eid} 的變更只在允許的元件上",
                    f"Groth16 證明（{zk.get('prove_ms')} ms）驗證通過：兩份已承諾的設計只在 "
                    f"{'、'.join(str(a['ref']) for a in pkg['allowed']) or '（無）'} 上不同。"
                    "驗證者不需要看到電路。" + ("兩個根都在觀察者的簽章鏈裡。" if signed else ""), refs)
            if not signed:
                rep.add("MEDIUM", "ZK_COMMIT_UNSIGNED", f"{eid} 的證明用到的根沒有全部出現在觀察者簽章鏈裡",
                        "證明本身有效，但「修改後」的根還沒有被觀察者簽章（觀察者可能還在執行，或結束時沒有完成承諾）。"
                        "請在觀察者結束後重新打包。", refs)


def _budget_checks(rep, model: list[dict], design: dict | None, out: dict) -> None:
    usage = (design or {}).get("usage")
    if usage:
        out["usage"] = usage
    b_routed = [r for r in model if r.get("kind") == "model_routed" and r["data"].get("reason") == "budget"]
    b_refused = [r for r in model if r.get("kind") == "model_budget_refused"]
    if b_routed:
        b = b_routed[0]["data"].get("budget") or {}
        rep.add("INFO", "BUDGET_ROUTED", f"雲端 token 預算用完，{len(b_routed)} 個請求改走地端模型",
                f"{b.get('user')} 今天已用 {b.get('used', 0):,}／{b.get('limit', 0):,} token；"
                "之後的請求沒有送雲端，改由地端模型處理。", [f"M{r['seq']}" for r in b_routed[:8]])
    if b_refused:
        b = b_refused[0]["data"].get("budget") or {}
        rep.add("MEDIUM", "BUDGET_REFUSED", f"預算用完且地端不可用，{len(b_refused)} 個請求被拒絕",
                f"{b.get('user')} 今天已用 {b.get('used', 0):,}／{b.get('limit', 0):,} token；"
                "SiNotary 選擇停止，而不是超支。", [f"M{r['seq']}" for r in b_refused[:8]])
