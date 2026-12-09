"""AI 變更審查：告訴工程師「這個變更在電路上代表什麼」。

分工（跟引用牆同一個原則：LLM 永遠不是最後的裁判）：
  - 「改了什麼」由 schdiff 從 netlist 確定性算出，整理成編號事實 N1、N2…；
  - LLM 只負責解釋工程後果，而且每一句都必須引用事實編號，引用不存在或沒有引用的句子直接刪掉；
  - 因為內容是機密電路，審查只送「地端模型」（同一個 AMD 端點），沒有地端就只給確定性的事實清單，絕不送雲端。
"""
from __future__ import annotations

import json
import re
import urllib.request

from . import routing

SYSTEM = ("SINOTARY_REVIEW。你是資深硬體工程師，負責審查 AI agent 對電路圖做的修改。"
          "只能根據提供的事實（N 編號）推論，每一句結尾都要用 [N1] 這種格式引用事實；沒有根據的話不要說。"
          "用繁體中文，回傳 JSON：{\"summary\": \"一句話結論\", \"risk\": \"high|medium|low\", "
          "\"points\": [{\"text\": \"...[N1]\", \"refs\": [\"N1\"]}]}，points 最多 5 點。")


def facts_from(diff: dict) -> list[dict]:
    facts = []

    def add(text, refs):
        facts.append({"id": f"N{len(facts) + 1}", "text": text, "refs": sorted(set(refs))})

    comps = diff["components"]
    for c in comps["changed"]:
        for k, (a, b) in c["fields"].items():
            if k == "inst_value":
                continue
            if k == "props":
                for pk in b:
                    add(f"{c['ref']} 的屬性「{pk}」由 {a.get(pk)} 改為 {b.get(pk)}（{c.get('file')}）", [c["ref"]])
                continue
            label = {"value": "數值", "footprint": "封裝", "ref": "編號", "dnp": "不上件標記"}.get(k, k)
            add(f"{c['ref']} 的{label}由 {a} 改為 {b}（{c.get('file')}）", [c["ref"]])
    for c in comps["removed"]:
        add(f"{c['ref']}（{c.get('value')}，{c.get('lib_id')}）被刪除", [c["ref"]])
    for c in comps["added"]:
        add(f"新增 {c['ref']}（{c.get('value')}，{c.get('lib_id')}）", [c["ref"]])
    for item in diff.get("context") or []:
        for n in item["nets"]:
            if n["net"] == "GND" or n["size"] > 30:
                add(f"修改前 {item['ref']} 的 {','.join(p.split('.')[1] for p in n['pins'])} 腳接在 {n['net']}"
                    f"（共 {n['size']} 個接點）", [item["ref"]])
                continue
            others = "、".join(f"{o['node']}（{o.get('value')}）" for o in n["others"])
            add(f"修改前 {item['ref']} 接在網路 {n['net']}，同一網路上還有：{others or '無'}",
                [item["ref"]] + [o["node"].split(".")[0] for o in n["others"]])
    for ch in diff.get("nets") or []:
        if ch["lost"] and ch["net"] != "GND":
            add(f"網路 {ch['net']} 少了接點 {', '.join(ch['lost'])}", [x.split(".")[0] for x in ch["lost"]])
        if ch.get("gained") and not ch.get("new"):
            add(f"網路 {ch['net']} 多了接點 {', '.join(ch['gained'])}", [x.split(".")[0] for x in ch["gained"]])
    return facts


QTY_RE = re.compile(r"(\d+(?:\.\d+)?)\s*(Ω|ohm|歐姆|[kKM]Ω?|[pnuµm]F|[pnuµm]H|mA|uA|µA|A|mV|V|MHz|GHz|kHz|dB)(?![A-Za-z])")


def _norm_qty(num: str, unit: str) -> str:
    u = unit.replace("ohm", "Ω").replace("歐姆", "Ω").replace("µ", "u")
    return f"{float(num):g}{u.rstrip('Ω') if u in ('kΩ', 'KΩ', 'MΩ') else u}".lower()


def _ungrounded(text: str, facts_text: str) -> list[str]:
    """句子裡的元件編號、帶單位的數值，必須出現在它引用的事實裡。回傳對不上的部分。"""
    from .schdiff import refs_in_text
    bad = sorted(refs_in_text(text) - refs_in_text(facts_text))
    have = {_norm_qty(n, u) for n, u in QTY_RE.findall(facts_text)}
    bare = set(re.findall(r"\d+(?:\.\d+)?", facts_text))
    for n, u in QTY_RE.findall(text):
        # 事實常寫成「由 18 改為 22」不帶單位：數字本身出現在事實裡也算
        if _norm_qty(n, u) not in have and n not in bare:
            bad.append(f"{n}{u}")
    return bad


def _validate(raw: dict, ids: set[str], facts: list[dict] | None = None) -> tuple[dict, int]:
    """引用牆：沒有引用、引用不存在的事實、或內容對不上引用的事實（編號／數值是編出來的），整句刪掉。"""
    by_id = {f["id"]: f["text"] for f in facts or []}
    dropped, points, rejected = 0, [], []
    for p in raw.get("points") or []:
        text = str(p.get("text", "")).strip()
        cited = set(re.findall(r"\[(N\d+)\]", text)) | set(p.get("refs") or [])
        if not cited or not cited <= ids:
            dropped += 1
            rejected.append({"text": text[:200], "why": "沒有引用或引用不存在的事實"})
            continue
        if by_id:
            bad = _ungrounded(re.sub(r"\[N\d+\]", "", text), " ".join(by_id[c] for c in cited))
            if bad:
                dropped += 1
                rejected.append({"text": text[:200], "why": "引用的事實裡沒有：" + "、".join(bad)})
                continue
        points.append({"text": text, "refs": sorted(cited)})
    summary = str(raw.get("summary", "")).strip()
    if by_id and summary and _ungrounded(summary, " ".join(by_id.values())):
        rejected.append({"text": summary[:200], "why": "結論提到事實裡沒有的元件或數值"})
        summary = ""
    risk = raw.get("risk") if raw.get("risk") in ("high", "medium", "low") else None
    return {"summary": summary, "risk": risk, "points": points, "rejected": rejected}, dropped


def _ask_onprem(facts: list[dict], claim: dict | None, cfg: dict, timeout: float = 120) -> tuple[dict, dict]:
    user = {"facts": facts, "agent_claimed_refs": (claim or {}).get("claimed"),
            "undisclosed_refs": (claim or {}).get("undisclosed")}
    body = {"model": cfg.get("model") or "onprem", "max_tokens": 1500, "stream": False, "system": SYSTEM,
            "messages": [{"role": "user", "content": json.dumps(user, ensure_ascii=False)}]}
    data = json.dumps(body, ensure_ascii=False).encode()
    headers = routing.onprem_headers({"content-type": "application/json", "anthropic-version": "2023-06-01"}, cfg)
    req = urllib.request.Request(cfg["url"].rstrip("/") + "/v1/messages", data=data, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        msg = json.loads(r.read())
        att = routing.parse_attestation(r.headers)
    text = "".join(b.get("text", "") for b in msg.get("content") or [] if b.get("type") == "text")
    m = re.search(r"\{.*\}", text, re.S)
    raw = json.loads(m.group(0)) if m else {"summary": text[:200], "points": []}
    import hashlib
    ver = routing.verify_attestation(att, cfg.get("pubkey"), hashlib.sha256(data).hexdigest()) if att else None
    return raw, {"model": msg.get("model"), "attest": {"claims": (att or {}).get("claims"), **(ver or {})} if att else None}


def review(diff: dict | None, claim: dict | None, pol: dict | None = None, use_llm: bool = True) -> dict | None:
    if not diff:
        return None
    facts = facts_from(diff)
    if not facts:
        return {"facts": [], "generated_by": "deterministic", "summary": "沒有偵測到電路變更", "points": []}
    out = {"facts": facts, "generated_by": "deterministic", "summary": None, "points": [], "risk": None}
    cfg = routing.onprem_config(pol)
    if not use_llm:
        return out
    if not cfg.get("url"):
        out["note"] = "沒有設定地端模型，機密電路不送雲端，只提供確定性事實清單"
        return out
    try:
        raw, meta = _ask_onprem(facts, claim, cfg)
        res, dropped = _validate(raw, {f["id"] for f in facts}, facts)
        out.update(res)
        out.update({"generated_by": f"onprem:{meta.get('model')}", "dropped_uncited": dropped,
                    "attest": meta.get("attest")})
    except Exception as e:
        out["note"] = f"地端模型審查失敗，只提供事實清單：{e!r}"[:300]
    return out
