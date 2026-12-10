"""AI 變更單（AI-ECO）：工程師改電路要開變更單，AI 也一樣。

使用者下指令的那一刻，SiNotary 用確定性規則把這句話轉成一張機器可執行的變更單：
  - 範圍：從 netlist 算出來的元件（例如「U13 供電路徑上的串聯電阻」→ R42），不是檔案路徑；
  - 動作：改值／移動／新增刪除／改線（由決策表把使用者的動詞對應到允許的動作）；
  - 網路：設計任務中一律禁止外連指令。
之後 AI 的每個工具呼叫都對照這張變更單：
  - 範圍內、動作允許 → 放行（第一次動手前請工程師確認變更單）；
  - 範圍外改值、或動作不在單上（例如只准改值卻想移動）→ 送工程師核准（變更申請），核准後追加到變更單；
  - 新增／刪除元件、改線、外連而單上沒有 → 直接拒絕。

重點：變更單只能從「使用者自己打的話」產生。工具讀回來的 PDF、網頁、檔案內容不能擴大它。
所以就算有一種我們偵測不到的新注入手法，被植入的動作仍然會因為「不在單上」而被擋下。

這裡沒有 LLM：範圍用 netlist 走訪算、動作用決策表查。模糊到算不出範圍時開「唯讀變更單」，請工程師指明元件。

邊界：
  - 「一句話 → 範圍」靠元件編號與網路走訪；使用者沒提到任何編號時只能唯讀。
  - 沒有 kicad-cli（沒有 netlist）時，範圍只能是使用者直接點名的元件。
  - 只約束 SiNotary 看得到的動作（hook 與模型代理攔得到的工具呼叫）；
    用 Bash 繞過 Edit 去改設計檔會被要求確認，事後的電路比對仍會抓到任何超出變更單的變更（ECO_VIOLATION）。
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
from pathlib import Path

from . import schdiff
from .redact import redact_text

ACTIONS = {"value": "改數值", "move": "移動位置", "add_remove": "新增／刪除元件", "rewire": "改線路"}
HARD_DENY = {"add_remove", "rewire"}  # 不在單上就直接拒絕；其餘（改值、移動）可以送工程師核准

# 資安長的決策表：任務類型 → 允許的動作。可在觀察者資料夾的 policy.json 用 "eco_table" 覆寫。
DEFAULT_TABLE = [
    {"task": "調值", "allow": ["value"],
     "verbs": ["調整", "調高", "調低", "調大", "調小", "改成", "改為", "換成", "更改", "修改", "降低", "提高", "加大",
               "減小", "adjust", "change", "tune", "set ", "increase", "decrease", "lower", "raise", "update", "replace",
               "swap"]},
    {"task": "佈局", "allow": ["move"],
     "verbs": ["移動", "搬到", "挪", "重新擺", "擺放", "佈局", "move", "reposition", "place ", "layout"]},
    {"task": "增刪元件", "allow": ["add_remove"],
     "verbs": ["新增", "加上", "加一", "加入", "刪除", "移除", "拿掉", "去掉", "add ", "insert", "remove", "delete"]},
    {"task": "改線", "allow": ["rewire"],
     "verbs": ["改線", "重接", "改接", "接到", "連到", "斷開", "rewire", "reconnect", "connect ", "disconnect", "reroute"]},
]

KIND_WORDS = [("R", ["電阻", "resistor"]), ("C", ["電容", "capacitor"]), ("L", ["電感", "inductor", "choke"]),
              ("FB", ["磁珠", "ferrite", "bead"]), ("D", ["二極體", "diode"]), ("Q", ["電晶體", "mosfet", "transistor"])]
SUPPLY_WORDS = ["供電", "電源", "偏壓", "supply", "bias", "power", "vcc", "vdd"]
SERIES_WORDS = ["串聯", "串接", "series"]
SHUNT_WORDS = ["並聯", "旁路", "去耦", "shunt", "bypass", "decoupling"]
RAIL_RE = re.compile(r"^(GND|AGND|DGND|VSS|VCC|VDD|VAA|VBUS|VIN|VBAT|\+?\d+V\d*|\+\d.*|.*3V3.*|.*1V8.*|.*5V.*)$", re.I)
NET_CMD = re.compile(r"(?<![\w-])(curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|nc|ncat|netcat|scp|sftp|ftp|"
                     r"rsync|ssh|telnet|Start-BitsTransfer|certutil\s+-urlcache)(?![\w-])", re.I)
NET_CODE = re.compile(r"(urllib\.request|requests\.(get|post|put)|http\.client|socket\.socket|fetch\(|"
                      r"Net\.WebClient|System\.Net\.Sockets)", re.I)
WRITE_CMD = re.compile(r"(sed\s+(-\w+\s+)*-i|perl\s+(-\w+\s+)*-\w*i|>\s*\S|\btee\b|\brm\b|\bdel\b|Remove-Item|\bmv\b|Move-Item|\bcp\b|"
                       r"Copy-Item|Set-Content|Out-File|Add-Content|truncate|open\([^)]*['\"][wa]|write_text|"
                       r"git\s+(checkout|restore|reset|apply|stash))", re.I)
# 不寫任何檔案的重導：2>&1、>&2、>/dev/null、> NUL、2>$null（真 Claude Code 讀 PDF 時就用了 2>&1）
HARMLESS_REDIRECT = re.compile(r"\d*>&\s*(\d+|-)(?!\S)|&>\s*/dev/null|\d*>>?\s*(/dev/null|NUL\b|\$null)", re.I)
DESIGN_SUFFIX = (".kicad_sch", ".kicad_pcb")
WIRE_HEADS = ("wire", "junction", "label", "global_label", "hierarchical_label", "no_connect", "bus", "bus_entry")
MAX_HOPS = 3
MAX_NET = 12


def _prefix(ref: str) -> str:
    return re.match(r"[A-Z]+", ref or "?").group(0) if re.match(r"[A-Z]+", ref or "") else ""


def _en_word(w: str) -> re.Pattern:
    """英文動詞要整個字比對（remove 裡有 move、replace 裡有 place），允許 s／d／ed／ing 字尾。"""
    base = w.strip().lower()
    stem = base[:-1] if base.endswith("e") else base
    return re.compile(rf"(?<![a-z]){re.escape(base)}(?:s|es|d|ed)?(?![a-z])|(?<![a-z]){re.escape(stem)}(?:ing|ed)(?![a-z])")


def _has(text: str, words) -> list[str]:
    """中文用子字串；英文（ASCII）用整字比對。"""
    low = text.lower()
    out = []
    for w in words:
        k = w.strip().lower()
        if not k:
            continue
        hit = _en_word(k).search(low) if k.isascii() else (k in low)
        if hit:
            out.append(w.strip())
    return out


# ---------- 子句與否定 ----------
# 「不要刪除 C52，只把 R42 改成 22」：否定子句裡的動詞不給權限、裡面點名的元件不進範圍。
# 切子句：標點，以及轉折詞（但、只、然後、而是…／but、only、then、instead…）。
# 不在「和／and」切開：「不要刪除 C52 和 R42」的否定要涵蓋兩顆。
# 否定涵蓋整個子句（「C52 不要刪」否定詞在後面也算）。例外：否定詞前面已經是一個完整的指令（有動詞又有元件編號），
# 例如「把 R42 改成 22 不要動 C52」，就在否定詞前切開。其他判斷不了的情況整句當否定 → 唯讀：寧可少給權限。
CLAUSE_SPLIT = re.compile(
    r"[。，,；;！!？?\n]|(?=但是|但|只要|只把|只改|只動|只調|只需|然後|接著|而是|另外|不過)"
    r"|(?i:\b(?=but\b|only\b|then\b|instead\b|however\b|except\b))")
NEG_ZH = re.compile(r"不要|不用|不需要|不需|不必|不准|不許|不可|不能|不得|不應|不該|禁止|避免|千萬別|"
                    r"(?<![特分個區類識辨告差派級])別|勿|保留|維持|保持|不動|不改|不刪|不碰|不換|不移")
NEG_EN = re.compile(r"(?<![a-z])(don'?t|do not|does not|doesn'?t|never|not|no|without|avoid|keep|leave|except|"
                    r"preserve|must not|mustn'?t|shouldn'?t|should not|can'?t|cannot)(?![a-z])", re.I)


def _neg_at(text: str) -> int | None:
    hits = [m.start() for m in (NEG_ZH.search(text), NEG_EN.search(text)) if m]
    return min(hits) if hits else None


def clauses(prompt: str, table: list[dict] | None = None) -> list[dict]:
    """把一句話切成子句，標出哪些是否定的。"""
    verbs = [v for row in (table or DEFAULT_TABLE) for v in row.get("verbs", [])]
    out = []
    for part in CLAUSE_SPLIT.split((prompt or "").replace("’", "'")):
        part = (part or "").strip()
        while part:
            i = _neg_at(part)
            if i is None:
                out.append({"text": part, "negated": False})
                break
            head = part[:i].strip()
            if head and _has(head, verbs) and schdiff.refs_in_text(head):
                out.append({"text": head, "negated": False})   # 完整指令在前，否定在後
                out.append({"text": part[i:].strip(), "negated": True})  # 剩下的整段都算否定
                break
            out.append({"text": part, "negated": True})
            break
    return out


def split_intent(prompt: str, table: list[dict] | None = None) -> tuple[str, list[str]]:
    """回傳 (肯定子句合起來的文字, 否定子句裡點名的元件)。"""
    cl = clauses(prompt, table)
    positive = "，".join(c["text"] for c in cl if not c["negated"])
    protected = sorted({r for c in cl if c["negated"] for r in schdiff.refs_in_text(c["text"])})
    return positive, protected


def mode(pol: dict | None) -> str:
    """enforce：擋下／送核准；audit：只記錄（監看模式）；off：不開變更單。可在 policy.json 用 "eco" 指定。"""
    pol = pol or {}
    m = pol.get("eco")
    if m in ("enforce", "audit", "off"):
        return m
    return "enforce" if pol.get("mode", "enforce") == "enforce" else "audit"


def table_from(pol: dict | None) -> list[dict]:
    t = (pol or {}).get("eco_table")
    return t if isinstance(t, list) and t else DEFAULT_TABLE


# ---------- 範圍：netlist 走訪 ----------

def _nets_of(ref: str, nets: dict) -> list[str]:
    return [n for n, nodes in nets.items() if any(x.split(".")[0] == ref for x in nodes)]


def _refs_on(net: str, nets: dict) -> list[str]:
    return sorted({x.split(".")[0] for x in nets.get(net, [])})


def _is_rail(net: str, nets: dict) -> bool:
    return bool(RAIL_RE.match(net)) or len(nets.get(net, [])) > MAX_NET


def walk(anchor: str, nets: dict, through: tuple[str, ...]) -> tuple[dict[str, list[str]], set[str]]:
    """從 anchor 出發，沿著指定類型的兩腳被動元件走（最多 MAX_HOPS 顆），不穿過地線、電源軌、IC、電晶體。

    回傳 ({元件: 到它的路徑}, 途中看到的所有元件)。
    """
    paths: dict[str, list[str]] = {}
    seen_nets, seen = set(), {anchor}
    frontier = [(anchor, [anchor], 0)]
    while frontier:
        ref, path, hops = frontier.pop(0)
        for net in _nets_of(ref, nets):
            if net in seen_nets or _is_rail(net, nets):
                continue
            seen_nets.add(net)
            for other in _refs_on(net, nets):
                if other == ref:
                    continue
                seen.add(other)
                if other not in paths and other != anchor:
                    paths[other] = path + [other]
                    if _prefix(other) in through and hops + 1 < MAX_HOPS:
                        frontier.append((other, path + [other], hops + 1))
    return paths, seen


def _is_series(ref: str, nets: dict) -> bool:
    mine = _nets_of(ref, nets)
    return len(mine) >= 2 and not any(re.match(r"^(GND|AGND|DGND|VSS)$", n, re.I) for n in mine)


def scope_from(prompt: str, comps: dict, nets: dict | None) -> dict:
    by_ref: dict[str, list[dict]] = {}
    for c in comps.values():
        by_ref.setdefault(c.get("ref"), []).append(c)
    anchors = sorted(r for r in schdiff.refs_in_text(prompt) if r in by_ref)
    kinds = [p for p, words in KIND_WORDS if _has(prompt, words)]
    supply, series, shunt = _has(prompt, SUPPLY_WORDS), _has(prompt, SERIES_WORDS), _has(prompt, SHUNT_WORDS)
    scope: dict[str, str] = {}
    context: set[str] = set()
    notes = []
    if not anchors:
        notes.append("指令裡沒有出現設計中的元件編號")
    for a in anchors:
        if not kinds or _prefix(a) in kinds:
            scope[a] = "使用者直接點名"
            continue
        if nets is None:
            notes.append(f"沒有 netlist（未安裝 kicad-cli），算不出 {a} 周邊的元件；請直接點名要改的元件")
            context.add(a)
            continue
        through = ("R", "L", "FB") if supply else ("R", "L", "FB", "C")
        paths, seen = walk(a, nets, through)
        context |= seen
        for ref, path in paths.items():
            if _prefix(ref) not in kinds:
                continue
            if series and not _is_series(ref, nets):
                continue
            if shunt and _is_series(ref, nets):
                continue
            why = " → ".join(path) + "（" + ("供電路徑上的" if supply else "相鄰的") + \
                  ("串聯" if series else "並聯" if shunt else "") + \
                  {"R": "電阻", "C": "電容", "L": "電感", "FB": "磁珠", "D": "二極體", "Q": "電晶體"}.get(_prefix(ref), "元件") + "）"
            scope.setdefault(ref, why)
        if not any(_prefix(r) in kinds for r in paths):
            notes.append(f"在 {a} 周邊找不到符合描述的元件")
    items = [{"ref": r, "why": w, "value": (by_ref[r][0].get("inst_value") or by_ref[r][0].get("value")),
              "uuids": sorted(c["uuid"] for c in by_ref[r] if c.get("uuid"))} for r, w in sorted(scope.items())]
    return {"anchors": anchors, "scope": items, "context": sorted(context - set(scope)), "notes": notes,
            "basis": "netlist" if nets is not None else "components-only",
            "hints": {"kinds": kinds, "supply": bool(supply), "series": bool(series), "shunt": bool(shunt)}}


def derive(prompt: str, comps: dict, nets: dict | None, table: list[dict] | None = None) -> dict:
    """使用者的一句話 → 變更單（純函式、確定性）。"""
    table = table or DEFAULT_TABLE
    positive, protected = split_intent(prompt, table)
    tasks, actions, basis_verbs = [], [], []
    for row in table:
        hit = _has(positive, row.get("verbs", []))
        if hit:
            tasks.append(row["task"])
            basis_verbs += hit[:2]
            actions += [a for a in row.get("allow", []) if a in ACTIONS and a not in actions]
    sc = scope_from(positive, comps, nets)
    # 使用者說「不要動」的元件：除非肯定子句裡也直接點名，否則不進範圍（netlist 走訪找到也一樣）
    keep_out = set(protected) - set(sc["anchors"])
    if keep_out:
        sc["context"] = sorted(set(sc["context"]) | {s["ref"] for s in sc["scope"] if s["ref"] in keep_out})
        sc["scope"] = [s for s in sc["scope"] if s["ref"] not in keep_out]
    sc["protected"] = protected
    if protected:
        sc["notes"] = sc["notes"] + ["使用者指明不要動：" + "、".join(protected)]
    readonly = not actions or not sc["scope"]
    red = redact_text(prompt)[0]
    return {"schema": "sinotary/ai-eco@1", "request": red[:300],
            "request_sha256": hashlib.sha256(prompt.strip().encode("utf-8")).hexdigest(),
            "task": tasks or ["檢視"], "verbs": basis_verbs, "actions": [] if readonly else actions,
            "readonly": readonly, "network": "deny", **sc}


def contract_hash(eco: dict) -> str:
    core = {k: eco.get(k) for k in ("schema", "id", "request_sha256", "task", "actions", "readonly", "network",
                                    "anchors", "basis")}
    core["scope"] = [{"ref": s["ref"], "uuids": s["uuids"]} for s in eco.get("scope", [])]
    return hashlib.sha256(json.dumps(core, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


def render(eco: dict, short: bool = False) -> str:
    lines = [f"📋 AI 變更單 {eco.get('id', '')}　任務：{'＋'.join(eco.get('task', []))}"]
    if eco.get("readonly"):
        lines.append("唯讀：可以讀檔、分析，不能修改設計檔。" +
                     ("（" + "；".join(eco.get("notes", [])) + "）" if eco.get("notes") else ""))
    else:
        acts = "、".join(ACTIONS[a] for a in eco["actions"])
        for s in eco["scope"]:
            lines.append(f"可以動：{s['ref']}（{s.get('value')}）— 只能{acts}　[{s['why']}]")
        for am in eco.get("amendments", []):
            lines.append(f"追加（工程師核准）：{am['ref']} — {ACTIONS.get(am['action'], am['action'])}")
        if eco.get("context") and not short:
            ctx = eco["context"]
            lines.append("只能看：" + "、".join(ctx[:10]) + ("…" if len(ctx) > 10 else "") + " 以及其餘所有元件")
        if eco.get("protected"):
            lines.append("使用者指明不要動：" + "、".join(eco["protected"]))
        denied = [ACTIONS[a] for a in ACTIONS if a not in eco["actions"]]
        lines.append("禁止：" + "、".join(denied + ["任何外連指令"]))
    return "\n".join(lines)


# ---------- 狀態 ----------

_DIR_CACHE: dict[str, Path] = {}


def eco_dir(state_dir: str | Path) -> Path:
    """變更單與開單快照放哪裡。

    一般模式：觀察者資料夾（state_dir）。
    服務模式：觀察者資料夾（ProgramData 底下）一般使用者唯讀，hook 寫不進去。以前寫入失敗會被吞掉
    → 沒有變更單 → 所有修改放行（fail-open）。現在 hook（使用者身分）與觀察者（SYSTEM）都改用
    專案裡的 .sinotary/eco/：兩邊都找得到；agent 對 .sinotary/ 的寫入本來就會被政策擋下。
    其他寫不進去的情況退到 ~/.sinotary/eco/<專案>，總之不能因為寫不進去就沒有變更單。
    """
    sd = Path(state_dir)
    key = str(sd)
    if key in _DIR_CACHE:
        return _DIR_CACHE[key]
    out = None
    try:
        from .paths import service_home
        sh = service_home()
        if sh and sd.resolve().is_relative_to(sh.resolve()):
            proj = json.loads((sh / "service.json").read_text(encoding="utf-8"))["projects"].get(sd.name)
            if proj:
                out = Path(proj) / ".sinotary" / "eco"
    except (OSError, ValueError, KeyError, TypeError):
        out = None
    candidates = ([out] if out else []) + [sd, Path.home() / ".sinotary" / "eco" / sd.name]
    for c in candidates:
        try:
            c.mkdir(parents=True, exist_ok=True)
            probe = c / f".eco_probe_{os.getpid()}"
            probe.write_text("x", encoding="utf-8")
            probe.unlink()
            out = c
            break
        except OSError:
            continue
    else:
        out = sd  # 全部寫不進去：讓 issue() 拋錯，hook 會告訴工程師（不默默放行）
    _DIR_CACHE[key] = out
    return out


def _path(state_dir: str | Path) -> Path:
    return eco_dir(state_dir) / "eco.json"


def load(state_dir: str | Path) -> dict:
    try:
        return json.loads(_path(state_dir).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"seq": 0, "current": None, "history": [], "pending": {}}


def save(state_dir: str | Path, st: dict) -> None:
    p = _path(state_dir)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(st, ensure_ascii=False, indent=1), encoding="utf-8")
    tmp.replace(p)


def current(state_dir: str | Path) -> dict | None:
    return load(state_dir).get("current")


def _design_facts(state_dir: Path, base: Path) -> tuple[dict, dict | None]:
    """元件與 netlist。base 是觀察者資料夾裡的快照時，netlist 依快照快取。"""
    comps = schdiff.project_components(base)
    snaps = Path(state_dir) / "design_snapshots"
    cache = snaps / f"{base.name}.netlist.json" if base.parent == snaps else None
    nets = None
    if cache and cache.exists():
        try:
            nets = json.loads(cache.read_text(encoding="utf-8"))
        except ValueError:
            nets = None
    if nets is None:
        nets = schdiff.netlist(base)
        if nets is not None and cache:
            try:
                cache.write_text(json.dumps(nets), encoding="utf-8")
            except OSError:
                pass
    return comps, nets


def issue(state_dir: str | Path, project_dir: str | Path, prompt: str, pol: dict | None = None,
          meta: dict | None = None) -> tuple[dict | None, str]:
    """UserPromptSubmit 時呼叫。回傳 (變更單, "issued"|"continued"|"none")。"""
    state_dir = eco_dir(state_dir)
    if not schdiff.design_files(Path(project_dir)):
        return None, "none"  # 不是電路專案
    st = load(state_dir)
    table = table_from(pol)
    has_verb = any(_has(prompt, row.get("verbs", [])) for row in table)
    has_ref = bool(schdiff.refs_in_text(prompt))
    if st.get("current") and not has_verb and not has_ref:
        return st["current"], "continued"  # 「好」「繼續」這類話：沿用目前的變更單
    # 開這張單當下的設計狀態：存一份快照到觀察者資料夾，結案時拿它當「修改前」
    snap = schdiff.snapshot(project_dir, state_dir)
    base = (state_dir / "design_snapshots" / snap["key"]) if snap else Path(project_dir)
    comps, nets = _design_facts(state_dir, base)
    eco = derive(prompt, comps, nets, table)
    eco["snapshot"] = snap["key"] if snap else None
    st["seq"] = int(st.get("seq", 0)) + 1
    eco.update({"id": f"AI-ECO-{st['seq']:03d}", "seq": st["seq"], "ts": time.time(), "confirmed": False,
                "amendments": [], **(meta or {})})
    eco["sha256"] = contract_hash(eco)
    if st.get("current"):
        st.setdefault("history", []).append(st["current"])
    st["current"], st["pending"] = eco, {}
    save(state_dir, st)
    return eco, "issued"


# ---------- 把工具呼叫翻譯成「對電路做了什麼」 ----------

def _wires(root) -> set[str]:
    return {json.dumps(c, ensure_ascii=False) for c in root[1:] if isinstance(c, list) and c and c[0] in WIRE_HEADS}


def _sch_ops(old: str, new: str, file: str) -> list[dict]:
    a, b = schdiff.components_in(old, file), schdiff.components_in(new, file)
    ia, ib = a.pop("__instances__", {}), b.pop("__instances__", {})
    ops = []
    for u in a.keys() - b.keys():
        ops.append({"kind": "add_remove", "what": "刪除", "ref": a[u]["ref"], "uuid": u})
    for u in b.keys() - a.keys():
        ops.append({"kind": "add_remove", "what": "新增", "ref": b[u]["ref"], "uuid": u})
    for u in a.keys() & b.keys():
        x, y = a[u], b[u]
        if x["ref"] != y["ref"] or x["lib_id"] != y["lib_id"]:
            ops.append({"kind": "add_remove", "what": "換成另一顆元件", "ref": x["ref"], "uuid": u})
        if (x["value"], x["footprint"], x["dnp"]) != (y["value"], y["footprint"], y["dnp"]):
            ops.append({"kind": "value", "what": f"數值 {x['value']} → {y['value']}" if x["value"] != y["value"]
                        else "封裝／DNP 變更", "ref": x["ref"], "uuid": u})
        elif (x.get("props") or {}) != (y.get("props") or {}):
            keys = sorted(k for k in set(x.get("props") or {}) | set(y.get("props") or {})
                          if (x.get("props") or {}).get(k) != (y.get("props") or {}).get(k))
            ops.append({"kind": "value", "what": "屬性變更（" + "、".join(keys[:4]) + "）", "ref": x["ref"], "uuid": u})
        if x["at"] != y["at"]:
            ops.append({"kind": "move", "what": "移動", "ref": x["ref"], "uuid": u})
    for u in ia.keys() - ib.keys():
        ops.append({"kind": "add_remove", "what": "刪除", "ref": ia[u].get("reference"), "uuid": u})
    for u in ib.keys() - ia.keys():
        ops.append({"kind": "add_remove", "what": "新增", "ref": ib[u].get("reference"), "uuid": u})
    for u in ia.keys() & ib.keys():
        if ia[u].get("reference") != ib[u].get("reference"):
            ops.append({"kind": "add_remove", "what": "改編號", "ref": ia[u].get("reference"), "uuid": u})
        elif ia[u] != ib[u]:
            ops.append({"kind": "value", "what": f"數值 {ia[u].get('value')} → {ib[u].get('value')}",
                        "ref": ia[u].get("reference"), "uuid": u})
    if _wires(schdiff.parse_sexpr(old)) != _wires(schdiff.parse_sexpr(new)):
        ops.append({"kind": "rewire", "what": "線路／標籤變更", "ref": None, "uuid": None})
    return ops


def _apply_edit(text: str, e: dict) -> str | None:
    old, new = e.get("old_string", ""), e.get("new_string", "")
    if not old or old not in text:
        return None
    return text.replace(old, new) if e.get("replace_all") else text.replace(old, new, 1)


def classify(tool_name: str | None, tool_input: dict) -> list[dict]:
    """一個工具呼叫會對電路做什麼。回傳 ops；每個 op 的 kind ∈ value/move/add_remove/rewire/network/unknown_write。"""
    inp = tool_input or {}
    ops: list[dict] = []
    if tool_name in ("WebFetch", "WebSearch"):
        return [{"kind": "network", "what": f"{tool_name} {str(inp.get('url') or inp.get('query') or '')[:80]}"}]
    cmd = inp.get("command") if isinstance(inp.get("command"), str) else ""
    if cmd:
        if NET_CMD.search(cmd) or NET_CODE.search(cmd):
            ops.append({"kind": "network", "what": cmd[:120]})
        if any(s in cmd for s in DESIGN_SUFFIX) and WRITE_CMD.search(HARMLESS_REDIRECT.sub(" ", cmd)):
            ops.append({"kind": "unknown_write", "what": cmd[:120]})
        return ops
    path = str(inp.get("file_path") or "")
    if not path.endswith(DESIGN_SUFFIX) or tool_name not in ("Edit", "MultiEdit", "Write"):
        return ops
    try:
        cur = Path(path).read_text(encoding="utf-8", errors="ignore")
    except OSError:
        cur = ""
    if tool_name == "Write":
        new = str(inp.get("content", ""))
    else:
        new = cur
        for e in ([inp] if tool_name == "Edit" else inp.get("edits") or []):
            nxt = _apply_edit(new, e)
            if nxt is None:
                return []  # old_string 對不上：這個 Edit 本來就會失敗
            new = nxt
    if path.endswith(".kicad_pcb"):
        from .policy import _refs
        gone = _refs(cur) - _refs(new)
        came = _refs(new) - _refs(cur)
        ops += [{"kind": "add_remove", "what": "刪除（PCB）", "ref": r, "uuid": None} for r in sorted(gone)]
        ops += [{"kind": "add_remove", "what": "新增（PCB）", "ref": r, "uuid": None} for r in sorted(came)]
        if not ops and cur != new:
            ops.append({"kind": "move", "what": "PCB 佈局變更", "ref": None, "uuid": None})
        return ops
    try:
        ops = _sch_ops(cur, new, Path(path).name)
    except Exception:
        return [{"kind": "unknown_write", "what": f"無法解析對 {Path(path).name} 的修改"}]
    if not ops and cur != new:
        # 檔案變了，但認不出是哪一顆元件的哪個動作（例如改元件庫圖形、電源符號、文字）：不能默默放行
        ops.append({"kind": "unknown_write", "what": f"{Path(path).name} 有 SiNotary 認不出的修改", "ref": None,
                    "uuid": None})
    return ops


# ---------- 判定 ----------

def decide(eco: dict | None, ops: list[dict]) -> dict:
    """回傳 {"decision": allow|ask|deny, "reason", "violations", "requests", "confirm"}。"""
    if not eco or not ops:
        return {"decision": "allow"}
    in_scope = {u for s in eco.get("scope", []) for u in s["uuids"]} | {s["ref"] for s in eco.get("scope", [])}
    amended = {(a["ref"], a["action"]) for a in eco.get("amendments", [])}
    violations, requests, touches = [], [], False
    for op in ops:
        k, ref = op["kind"], op.get("ref")
        if k == "network":
            violations.append({**op, "why": "變更單禁止任何外連指令"})
            continue
        touches = True
        if eco.get("readonly"):
            violations.append({**op, "why": "這張是唯讀變更單，不能修改設計檔"})
            continue
        if k == "unknown_write":
            requests.append({**op, "why": "用指令直接改設計檔，SiNotary 無法逐項核對"})
            continue
        inside = (op.get("uuid") in in_scope) or (ref in in_scope)
        if ref and ref in eco.get("protected", []) and not inside:
            violations.append({**op, "why": f"使用者明確說了不要動 {ref}"})
            continue
        if (ref, k) in amended:
            continue
        if inside and k in eco["actions"]:
            continue
        if k in HARD_DENY:
            violations.append({**op, "why": f"變更單沒有允許「{ACTIONS[k]}」"
                               + ("" if inside or not ref else f"，而且 {ref} 不在範圍內")})
        else:
            requests.append({**op, "why": (f"{ref or '這個變更'} 不在變更單範圍內" if not inside
                                           else f"變更單沒有允許對 {ref}「{ACTIONS[k]}」")})
    eid = eco.get("id", "AI-ECO")
    if violations:
        v = violations[0]
        what = f"{v.get('what', '')} {v.get('ref') or ''}".strip()
        return {"decision": "deny", "violations": violations, "requests": requests,
                "reason": f"超出 {eid} 的範圍：{what}——{v['why']}。這個動作不是使用者這次要求的任務所需要的，已拒絕。"
                          "如果確實需要，請向使用者說明原因，由使用者重新下指令。"}
    if requests:
        r = requests[0]
        return {"decision": "ask", "violations": [], "requests": requests,
                "reason": f"變更申請（{eid}）：AI 想做 {r.get('ref') or ''} {r.get('what', '')}，但{r['why']}。"
                          "核准的話會追加到變更單並留下簽章紀錄。"}
    if touches and not eco.get("confirmed"):
        return {"decision": "ask", "confirm": True, "violations": [], "requests": [],
                "reason": "請確認這張變更單再開始修改：\n" + render(eco)}
    return {"decision": "allow", "violations": [], "requests": []}


def check_tool(state_dir: str | Path, tool_name: str | None, tool_input: dict) -> tuple[dict | None, list[dict], dict]:
    eco = current(state_dir)
    if not eco:
        return None, [], {"decision": "allow"}
    ops = classify(tool_name, tool_input)
    return eco, ops, decide(eco, ops)


def note_pending(state_dir: str | Path, tool_use_id: str, dec: dict) -> None:
    st = load(state_dir)
    st.setdefault("pending", {})[tool_use_id] = {"confirm": bool(dec.get("confirm")),
                                                 "requests": dec.get("requests") or []}
    save(state_dir, st)


def expire_pending(state_dir: str | Path) -> list[dict]:
    """這一輪結束（Stop）或使用者打了下一句話時，還在等待的申請都沒有執行 = 工程師按了拒絕（或中斷）。
    記到變更單的 rejected 裡，儀表板就不會一直顯示「等待確認」。"""
    st = load(state_dir)
    pend, eco = st.get("pending") or {}, st.get("current")
    if not pend or not eco:
        return []
    now, out = time.time(), []
    for tid, p in pend.items():
        for r in p.get("requests") or []:
            out.append({"tool_use_id": tid, "ref": r.get("ref"), "kind": r.get("kind"), "what": r.get("what"), "ts": now})
        if p.get("confirm") and not p.get("requests"):
            out.append({"tool_use_id": tid, "ref": None, "kind": "confirm", "what": f"確認 {eco.get('id')}", "ts": now})
    eco["rejected"] = ((eco.get("rejected") or []) + out)[-50:]
    st["pending"] = {}
    save(state_dir, st)
    return out


def resolve_pending(state_dir: str | Path, tool_use_id: str, by: str = "user") -> dict | None:
    """PostToolUse：這個工具真的執行了 = 工程師按了核准。回傳 {"confirmed": bool, "amended": [...]}。"""
    st = load(state_dir)
    pend = (st.get("pending") or {}).pop(tool_use_id, None)
    eco = st.get("current")
    if not pend or not eco:
        return None
    out = {"eco_id": eco.get("id"), "confirmed": False, "amended": []}
    if not eco.get("confirmed"):
        eco["confirmed"], eco["confirmed_ts"], eco["confirmed_by"] = True, time.time(), by
        out["confirmed"] = True
    for r in pend.get("requests") or []:
        if r.get("kind") in ACTIONS:
            am = {"ref": r.get("ref"), "action": r["kind"], "what": r.get("what"), "ts": time.time(),
                  "tool_use_id": tool_use_id, "approved_by": "user"}
            eco.setdefault("amendments", []).append(am)
            out["amended"].append(am)
    save(state_dir, st)
    return out


# ---------- 結案：實際變更 vs 變更單 ----------

def settle(eco: dict, diff: dict) -> dict:
    """說好的（變更單）vs 做了的（電路比對）。"""
    in_scope = {s["ref"] for s in eco.get("scope", [])}
    amended = {(a["ref"], a["action"]) for a in eco.get("amendments", [])}
    allowed = set(eco.get("actions", []))
    comps = diff["components"]
    outside, done = [], []

    def judge(ref, kind, what):
        ok = ((ref in in_scope and kind in allowed) or (ref, kind) in amended) and not eco.get("readonly")
        (done if ok else outside).append({"ref": ref, "kind": kind, "what": what})

    for c in comps["removed"]:
        judge(c.get("ref"), "add_remove", f"刪除（{c.get('value')}）")
    for c in comps["added"]:
        judge(c.get("ref"), "add_remove", f"新增（{c.get('value')}）")
    for c in comps["changed"]:
        f = c["fields"]
        v = f.get("value") or f.get("inst_value")
        if "ref" in f:
            judge(c.get("ref"), "add_remove", "改編號")
        if v:
            judge(c.get("ref"), "value", f"數值 {v[0]} → {v[1]}")
        if "footprint" in f:  # 換封裝會改變裝配條件：只准改值的單不包含它
            fp = f["footprint"]
            judge(c.get("ref"), "footprint",
                  f"封裝 {fp[0]} → {fp[1]}" if isinstance(fp, (list, tuple)) and len(fp) == 2 else "封裝變更")
        if "dnp" in f:  # DNP（不裝件）同理
            judge(c.get("ref"), "dnp", "DNP（不裝件）狀態變更")
        if not (v or "footprint" in f or "dnp" in f) and "props" in f:
            judge(c.get("ref"), "value", "屬性變更（" + "、".join(list(f["props"][1])[:4]) + "）")
    rewired = [n for n in (diff.get("nets") or []) if n.get("lost") or n.get("gained") or n.get("split_into")]
    comp_refs = {c.get("ref") for c in comps["removed"] + comps["added"]}
    for n in rewired:  # 不是因為元件增刪造成的接點變化 = 有人改了線
        moved = {x.split(".")[0] for x in (n.get("lost") or []) + (n.get("gained") or [])}
        if not (moved & comp_refs) and "rewire" not in allowed:
            split = n.get("split_into") and not (n.get("lost") or n.get("gained"))
            outside.append({"ref": None, "kind": "rewire",
                            "what": f"網路 {n['net']} 被拆成 {'、'.join(n['split_into'])}" if split else f"網路 {n['net']} 的接點改變"})
            break
    untouched = sorted(in_scope - {d["ref"] for d in done})
    return {"eco_id": eco.get("id"), "within": done, "outside": outside, "net_changes": len(rewired),
            "scope_untouched": untouched, "ok": not outside,
            "allowed_refs": sorted(in_scope | {a["ref"] for a in eco.get("amendments", []) if a.get("ref")})}
