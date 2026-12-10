"""變更單結案：每一張 AI 變更單各自對帳（說好的 vs 做了的），並產生零知識證明。

「修改前」= 開單當下存進觀察者資料夾的快照；「修改後」= 下一張單的快照，或專案現況（最後一張）。
"""
from __future__ import annotations

import json
from pathlib import Path

from . import eco as eco_mod
from . import schdiff, zkcommit, zkp


def _commit_ref(observer: list[dict], key: str | None, root: str) -> dict:
    """在觀察者的簽章鏈裡找這個根。"""
    for r in observer:
        d = r.get("data") or {}
        if r.get("kind") == "design_commit" and str(d.get("root")) == str(root):
            return {"ref": f"O{r['seq']}", "key": d.get("key"), "reason": d.get("reason"), "signed": True}
    return {"ref": None, "key": key, "signed": False}


def _commit_scheme(observer: list[dict], key: str | None) -> str | None:
    """觀察者為這份快照簽進鏈的承諾用了哪一套 scheme（有沒有接線）；找不到就回 None。"""
    found = None
    for r in observer or []:
        d = r.get("data") or {}
        if key and r.get("kind") == "design_commit" and d.get("key") == key:
            found = d.get("scheme")
    return found


def collect(agent: list[dict]) -> list[dict]:
    """從 agent 紀錄還原每張變更單（含之後的確認與追加）。"""
    ecos: dict[str, dict] = {}
    order = []
    for r in agent:
        d, k = r.get("data") or {}, r.get("kind")
        if k == "EcoIssued":
            e = json.loads(json.dumps(d["eco"]))
            e["_ref"], e["_mode"], e["_decisions"], e["_ts"] = f"A{r['seq']}", d.get("mode"), [], r.get("ts")
            e["amendments"], e["confirmed"] = [], False
            ecos[e["id"]] = e
            order.append(e["id"])
        elif k == "EcoConfirmed" and d.get("eco_id") in ecos:
            ecos[d["eco_id"]]["confirmed"] = True
            ecos[d["eco_id"]]["_confirm_ref"] = f"A{r['seq']}"
            ecos[d["eco_id"]]["confirmed_by"] = d.get("by") or "user"
            ecos[d["eco_id"]]["confirm_mode"] = d.get("permission_mode")
        elif k == "EcoAmended" and d.get("eco_id") in ecos:
            ecos[d["eco_id"]]["amendments"].append({**{x: d.get(x) for x in ("ref", "action", "what", "ts", "by",
                                                                              "permission_mode")},
                                                    "_ref": f"A{r['seq']}"})
        elif k == "EcoDecision" and d.get("eco_id") in ecos and d.get("decision") != "allow":
            ecos[d["eco_id"]]["_decisions"].append({**{x: d.get(x) for x in ("decision", "enforced", "tool", "reason",
                                                                              "tool_use_id", "confirm")},
                                                    "ops": d.get("violations") or d.get("requests") or d.get("ops"),
                                                    "_ref": f"A{r['seq']}"})
    return [ecos[i] for i in order]


def close_all(state_dir: str | Path, project_dir: str | Path, agent: list[dict], observer: list[dict],
              model: list[dict] | None = None, prove: bool = True, zk: bool = True) -> dict | None:
    state_dir, project_dir = Path(state_dir), Path(project_dir)
    ecos = collect(agent)
    if not ecos:
        return None
    # 模型證人獨立看到的：變更單依據的那句話是不是使用者自己打的
    seen = {}
    blocked = {}
    for r in model or []:
        d = r.get("data") or {}
        if r.get("kind") == "model_request" and d.get("eco"):
            seen[d["eco"]["id"]] = seen.get(d["eco"]["id"], False) or bool(d["eco"].get("prompt_seen"))
        if r.get("kind") == "model_response":
            for tu in d.get("tool_uses") or []:
                dec = tu.get("decision") or {}
                if dec.get("eco_id"):
                    blocked.setdefault(dec.get("eco_id"), []).append(
                        {"decision": "deny", "enforced": dec.get("action") == "block", "tool": tu.get("name"),
                         "reason": dec.get("eco_reason"), "evidence": dec.get("eco_evidence"),
                         "also": dec.get("rule") if dec.get("rule") != "eco_scope" else None,
                         "_ref": f"M{r['seq']}", "by": "model-proxy"})
    out = []
    salt = zkp.project_salt(state_dir)
    for i, e in enumerate(ecos):
        item = {"eco": {k: v for k, v in e.items() if not k.startswith("_")}, "issued_ref": e["_ref"],
                "mode": e["_mode"],
                # 稽核模式下 hook 與代理會各記一次同一個越界動作：以代理（agent 改不到）那筆為準
                "decisions": [d for d in e["_decisions"] if d.get("decision") != "deny" or d.get("enforced")
                              or not blocked.get(e["id"])] + blocked.get(e["id"], []),
                "confirm_ref": e.get("_confirm_ref"), "prompt_seen_by_model_witness": seen.get(e["id"]),
                "text": eco_mod.render(e), "issued_ts": e.get("_ts")}
        before = zkcommit.snapshot_dir(state_dir, e["snapshot"]) if e.get("snapshot") else None
        nxt = ecos[i + 1] if i + 1 < len(ecos) else None
        after = zkcommit.snapshot_dir(state_dir, nxt["snapshot"]) if nxt and nxt.get("snapshot") else project_dir
        if not before or not before.exists():
            item["settle"] = None
            out.append(item)
            continue
        diff = schdiff.design_diff(before, after)
        item["settle"] = eco_mod.settle(e, diff)
        item["components"] = diff["components"]  # 這一句指令期間的元件變更：拿來和這一輪的 AI 回報比對
        try:  # 範圍與鄰近元件的接腳網路：儀表板的「網表檢查」用來列出一小段 SPICE 格式的網表
            item["netlist"] = schdiff.excerpt(after, [x.get("ref") for x in e.get("scope") or []], e.get("context") or [])
        except Exception:
            item["netlist"] = None
        # ---- 零知識證明 ----
        if not zk:  # 即時儀表板：Poseidon 承諾要好幾秒，跳過
            item["zk"] = None
            out.append(item)
            continue
        try:
            # 葉子要和觀察者簽進鏈裡的承諾用同一套 scheme（較早的承諾沒有接線）
            committed = _commit_scheme(observer, e.get("snapshot"))
            wiring = None if committed is None else committed.endswith("+pin-nets")
            cb, sch_b = zkcommit.zk_components(before, snapshot=True, wiring=wiring)
            ca, sch_a = zkcommit.zk_components(after, snapshot=bool(nxt and nxt.get("snapshot")),
                                               wiring=sch_b == zkp.SCHEME_PINS)
            if sch_a != sch_b:  # 修改後拿不到 netlist：兩邊都退回只含元件層，證明包會寫明
                cb, _ = zkcommit.zk_components(before, wiring=False)
                ca, _ = zkcommit.zk_components(after, wiring=False)
            slots = zkcommit.load_slots(state_dir) or zkp.assign_slots(cb)
            built = zkp.build_input(salt, cb, ca, slots, item["settle"]["allowed_refs"])
            ci = built["circuit_input"]
            commits = {"before": _commit_ref(observer, e.get("snapshot"), ci["rootBefore"]),
                       "after": _commit_ref(observer, nxt.get("snapshot") if nxt else None, ci["rootAfter"])}
            proof, err, ms, verified = None, None, None, None
            if built["outside"]:
                err = (f"有 {len(built['outside'])} 個元件在變更單範圍外被變動，這個敘述不成立，所以不存在有效的證明。")
            elif prove:
                ok, why = zkp.available()
                if not ok:
                    err = f"未產生證明：{why}"
                else:
                    res = zkp.prove(ci)
                    proof, ms = res["proof"], res.get("ms")
                    verified = zkp.verify(proof, res["publicSignals"])
            pkg = zkp.package(e, built, proof, commits, err)
            item["zk"] = {"package": pkg, "prove_ms": ms, "verified": verified,
                          "outside_refs": built["outside_refs"], "changed_count": built["changed_count"]}
        except Exception as ex:  # 證明失敗不影響其他對帳
            item["zk"] = {"package": None, "error": repr(ex)[:300]}
        out.append(item)
    return {"ecos": out, "actions": eco_mod.ACTIONS}
