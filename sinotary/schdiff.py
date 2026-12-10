"""電路圖語意比對：不是比文字，而是比「元件」和「線路連接」。

  元件層：每個符號用 KiCad 的 UUID 對應（重新排版、改座標都不影響），比較編號、數值、封裝；新增／刪除一目了然。
  線路層：用 kicad-cli 匯出前後兩版 netlist，比較每條網路（net）上接了哪些元件接腳。
          拿掉一顆旁路電容時，會同時看到「元件不見了」和「某條電源網路少了一個接點」。
  kicad-cli 不在時退回只比元件（並在結果標明）。

快照：`sinotary init`／觀察者啟動時，把機密設計檔複製到觀察者資料夾（agent 改不到），之後跟現況比。
"""
from __future__ import annotations

import copy

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

DESIGN_EXT = (".kicad_sch", ".kicad_pro", ".kicad_pcb", ".kicad_sym")
SKIP_DIRS = {".git", ".sinotary", ".claude", "node_modules", "__pycache__"}
REF_RE = re.compile(r"(?<![A-Za-z0-9_])((?:R|C|L|U|Q|D|J|P|Y|X|T|F|FB|SW|K|TP|IC|RN|CN)\d{1,4})(?![A-Za-z0-9_])")


# ---------- 極簡 S-expression ----------

_TOK = re.compile(r'\s*(?:(\()|(\))|"((?:[^"\\]|\\.)*)"|([^\s()"]+))')


def parse_sexpr(text: str):
    stack, cur = [], []
    pos, n = 0, len(text)
    while pos < n:
        m = _TOK.match(text, pos)
        if not m:
            break
        pos = m.end()
        if m.group(1):
            stack.append(cur)
            cur = []
        elif m.group(2):
            done = cur
            cur = stack.pop() if stack else []
            cur.append(done)
        elif m.group(3) is not None:
            cur.append(("str", m.group(3).replace('\\"', '"')))
        elif m.group(4) is not None:
            cur.append(m.group(4))
    return cur[0] if cur else []


def _val(x):
    return x[1] if isinstance(x, tuple) else x


def _head(node):
    return node[0] if isinstance(node, list) and node and isinstance(node[0], str) else None


def _children(node, name):
    return [c for c in node[1:] if isinstance(c, list) and _head(c) == name]


def _first(node, name):
    c = _children(node, name)
    return c[0] if c else None


# ---------- 元件 ----------

def components_in(text: str, file: str = "") -> dict[str, dict]:
    root = parse_sexpr(text)
    out: dict[str, dict] = {}
    for sym in _children(root, "symbol"):
        if not _first(sym, "lib_id"):
            continue
        uid = _val(_first(sym, "uuid")[1]) if _first(sym, "uuid") else None
        props = {_val(p[1]): _val(p[2]) for p in _children(sym, "property") if len(p) > 2}
        ref = props.get("Reference", "?")
        if ref.startswith("#"):  # 電源符號（#PWR、#FLG）不是實體元件
            continue
        pts = []
        at = _first(sym, "at")
        if at and len(at) >= 3:
            pts.append((float(at[1]), float(at[2])))
        for pr in _children(sym, "property"):
            pa = _first(pr, "at")
            hidden = any(_head(e) == "effects" and any(c == "hide" or (_head(c) == "hide") for c in e[1:])
                         for e in pr[1:] if isinstance(e, list))
            if pa and len(pa) >= 3 and not hidden and _val(pr[1]) in ("Reference", "Value"):
                pts.append((float(pa[1]), float(pa[2])))
        out[uid] = {"uuid": uid, "ref": ref, "value": props.get("Value"), "footprint": props.get("Footprint"),
                    # 其他屬性（料號、描述、Datasheet…）：AI 常順手更新，要能認出是「改這顆元件」
                    "props": {k: v for k, v in props.items() if k not in ("Reference", "Value", "Footprint")},
                    "at": pts[0] if pts else None, "pts": pts,
                    "lib_id": _val(_first(sym, "lib_id")[1]), "file": file,
                    "dnp": any(_head(c) == "dnp" and len(c) > 1 and c[1] == "yes" for c in sym[1:] if isinstance(c, list))}
    # KiCad 6 的階層圖：真正的編號／數值寫在根圖的 symbol_instances
    inst = _first(root, "symbol_instances")
    if inst:
        for p in _children(inst, "path"):
            uid = _val(p[1]).split("/")[-1]
            fields = {_head(c): _val(c[1]) for c in p[2:] if isinstance(c, list) and len(c) > 1}
            out.setdefault("__instances__", {})[uid] = fields  # type: ignore[index]
    return out


_COMP_CACHE: dict[tuple, dict] = {}


def project_components(design_dir: Path) -> dict[str, dict]:
    """專案裡所有電路圖的元件。依檔案內容快取（解析一份大電路圖要 1 秒以上，雜湊只要幾毫秒），回傳複本。"""
    files = _design_glob(design_dir, "*.kicad_sch")
    key = _content_key(files)
    if key and key in _COMP_CACHE:
        return copy.deepcopy(_COMP_CACHE[key])
    comps = _project_components_uncached(files)
    if key:
        if len(_COMP_CACHE) > 16:
            _COMP_CACHE.clear()
        _COMP_CACHE[key] = copy.deepcopy(comps)
    return comps


def _project_components_uncached(files: list[Path]) -> dict[str, dict]:
    comps: dict[str, dict] = {}
    instances: dict[str, dict] = {}
    for p in files:
        c = components_in(p.read_text(encoding="utf-8", errors="ignore"), p.name)
        instances.update(c.pop("__instances__", {}))
        comps.update(c)
    for uid, f in instances.items():
        if uid in comps:
            comp = comps[uid]
            if f.get("reference") and comp["ref"].endswith("?"):
                comp["ref"] = f["reference"]
            # 兩邊不一致時兩個都留著，比對時任一邊變了都算
            comp["inst_value"] = f.get("value")
            comp["inst_ref"] = f.get("reference")
    return comps


def _eff(c: dict) -> tuple:
    return (c.get("value"), c.get("inst_value"), c.get("footprint"), c.get("dnp"))


def diff_components(a: dict, b: dict) -> dict:
    added = [b[u] for u in b if u not in a]
    removed = [a[u] for u in a if u not in b]
    changed = []
    for u in a.keys() & b.keys():
        x, y = a[u], b[u]
        fields = {}
        for k in ("ref", "value", "inst_value", "footprint", "dnp"):
            if x.get(k) != y.get(k) and not (k == "inst_value" and y.get(k) is None):
                fields[k] = [x.get(k), y.get(k)]
        px, py = x.get("props") or {}, y.get("props") or {}
        if px != py:
            keys = sorted(k for k in set(px) | set(py) if px.get(k) != py.get(k))
            fields["props"] = [{k: px.get(k) for k in keys}, {k: py.get(k) for k in keys}]
        if fields:
            changed.append({"uuid": u, "ref": y.get("ref"), "file": y.get("file"), "fields": fields})
    key = lambda c: c.get("ref") or ""
    return {"added": sorted(added, key=key), "removed": sorted(removed, key=key), "changed": sorted(changed, key=key)}


# ---------- 線路（netlist） ----------

_KICAD_CLI: dict[str, object] = {}


def kicad_cli() -> str | None:
    """找 kicad-cli。找到的結果一直沿用；找不到的結果 60 秒後重找（中途裝好 KiCad 也會抓到）。"""
    exe, ts = _KICAD_CLI.get("exe"), float(_KICAD_CLI.get("ts", 0.0))
    if exe and Path(str(exe)).exists():
        return str(exe)
    if not exe and ts and time.time() - ts < 60:
        return None
    exe = _find_kicad_cli()
    _KICAD_CLI.update(exe=exe, ts=time.time())
    return exe


def _find_kicad_cli() -> str | None:
    exe = shutil.which("kicad-cli")
    if exe:
        return exe
    # 任何已安裝的版本（KiCad 7 以上），新版優先。
    # 全機安裝：C:\Program Files\KiCad\<版本>\bin；只裝給目前使用者（winget 預設）：%LOCALAPPDATA%\Programs\KiCad\<版本>\bin
    bases = [os.environ.get("ProgramFiles", r"C:\Program Files"), r"C:\Program Files"]
    if os.environ.get("LOCALAPPDATA"):
        bases.append(os.path.join(os.environ["LOCALAPPDATA"], "Programs"))
    found = []
    for base in bases:
        for p in (Path(base) / "KiCad").glob("*/bin/kicad-cli.exe"):
            try:
                ver = tuple(int(x) for x in p.parent.parent.name.split(".") if x.isdigit())
            except ValueError:
                ver = ()
            if ver and ver[0] >= 7:
                found.append((ver, str(p)))
    return max(found)[1] if found else None


def _design_glob(design_dir: Path, pattern: str) -> list[Path]:
    """設計資料夾裡符合樣式的檔案，略過 .git、.sinotary 等資料夾。

    只看「相對於設計資料夾」的路徑：快照本身就放在 ~/.sinotary/... 底下，
    用絕對路徑判斷會把整份快照都略過（讀到 0 顆元件）。
    """
    base = Path(design_dir)
    out = []
    for p in sorted(base.rglob(pattern)):
        try:
            rel = p.relative_to(base).parts
        except ValueError:
            rel = p.parts
        if not any(part in SKIP_DIRS for part in rel[:-1]):
            out.append(p)
    return out


def root_sheet(design_dir: Path) -> Path | None:
    for pro in _design_glob(design_dir, "*.kicad_pro"):
        sch = pro.with_suffix(".kicad_sch")
        if sch.exists():
            return sch
    schs = _design_glob(design_dir, "*.kicad_sch")
    return schs[0] if schs else None


_NET_CACHE: dict[tuple, dict] = {}


def _content_key(files: list[Path]) -> tuple | None:
    """快取鍵用檔案內容的雜湊，不用修改時間：Windows 的檔案時間精度約 15 毫秒，同樣大小的兩次寫入可能拿到同一個時間。"""
    try:
        return tuple((str(f.resolve()), hashlib.sha1(f.read_bytes()).hexdigest()) for f in files)
    except OSError:
        return None


def netlist(design_dir: Path) -> dict[str, list[str]] | None:
    """kicad-cli 匯出 netlist。依電路圖檔的大小與修改時間快取（即時儀表板會反覆呼叫）。"""
    exe, root = kicad_cli(), root_sheet(design_dir)
    if not exe or not root:
        return None
    key = _content_key(_design_glob(design_dir, "*.kicad_sch"))
    key = (str(Path(root).resolve()),) + key if key else None
    if key and key in _NET_CACHE:
        return {k: list(v) for k, v in _NET_CACHE[key].items()}
    nets = _netlist_uncached(exe, root)
    if key and nets is not None:
        if len(_NET_CACHE) > 32:
            _NET_CACHE.clear()
        _NET_CACHE[key] = nets
        return {k: list(v) for k, v in nets.items()}
    return nets


# kicad-cli 開專案時會在專案資料夾留下鎖定檔、改寫 .kicad_prl。SiNotary 不能動使用者的專案，
# 所以把算 netlist 需要的檔案複製到暫存資料夾再跑（工程師同時開著 KiCad 也不會互相卡住）。
_NETLIST_INPUTS = ("*.kicad_sch", "*.kicad_pro", "*.kicad_sym", "*-cache.lib", "sym-lib-table")


def _netlist_uncached(exe: str, root: Path) -> dict[str, list[str]] | None:
    root = Path(root)
    with tempfile.TemporaryDirectory() as d:
        work = Path(d) / "design"
        work.mkdir()
        base = root.parent
        for pat in _NETLIST_INPUTS:
            for f in base.rglob(pat):
                rel = f.relative_to(base)
                if any(part in SKIP_DIRS for part in rel.parts[:-1]) or len(rel.parts) > 4:
                    continue
                dst = work / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(f, dst)
        out = Path(d) / "out.net"
        r = subprocess.run([exe, "sch", "export", "netlist", "--format", "kicadsexpr", "-o", str(out),
                            str(work / root.name)], capture_output=True, text=True, timeout=120, cwd=d)
        if r.returncode != 0 or not out.exists():
            return None
        tree = parse_sexpr(out.read_text(encoding="utf-8", errors="ignore"))
    nets: dict[str, list[str]] = {}
    for n in _children(_first(tree, "nets") or [], "net"):
        name = _val(_first(n, "name")[1])
        nodes = []
        for nd in _children(n, "node"):
            ref, pin = _val(_first(nd, "ref")[1]), _val(_first(nd, "pin")[1])
            nodes.append(f"{ref}.{pin}")
        nets[name] = sorted(nodes)
    return nets


def diff_nets(a: dict[str, list[str]], b: dict[str, list[str]]) -> list[dict]:
    """以接點集合比對（net 名稱可能因為自動命名而改變，所以用「接點」為主）。"""
    def node_to_net(nets):
        m = {}
        for name, nodes in nets.items():
            for x in nodes:
                m[x] = name
        return m
    na, nb = node_to_net(a), node_to_net(b)
    changes = []
    for name, nodes in a.items():
        if name == "GND" or len(nodes) > 60:  # 地線、大型電源網路：只列有變動的接點，避免洗版
            cnt: dict[str, int] = {}
            for x in nodes:
                if nb.get(x):
                    cnt[nb[x]] = cnt.get(nb[x], 0) + 1
            # 這條網路在新版本的對應：同名優先（地線、電源網路的名稱是固定的），否則取多數接點所在的網路
            main = name if name in cnt else (max(cnt, key=cnt.get) if cnt else None)
            lost = [x for x in nodes if x not in nb or nb.get(x) != main]  # 消失的腳＋移到別條網路的腳
            gained = [x for x in b.get(main, []) if na.get(x) != name] if main else []  # 從別處接進來的腳
            if lost or gained:
                changes.append({"net": name, "lost": lost, "gained": gained, "size": len(nodes)})
            continue
        # 新版本中，原本這些接點落在哪些網路
        new_names = {nb.get(x) for x in nodes if nb.get(x)}
        new_nodes = set()
        for nn in new_names:
            new_nodes |= set(b.get(nn, []))
        lost = sorted(set(nodes) - new_nodes)
        gained = sorted(new_nodes - set(nodes))
        if lost or gained or len(new_names) > 1:
            changes.append({"net": name, "lost": lost, "gained": gained, "size": len(nodes),
                            "split_into": sorted(n for n in new_names if n) if len(new_names) > 1 else None})
    for name, nodes in b.items():  # 全新的網路
        if all(x not in na for x in nodes):
            changes.append({"net": name, "lost": [], "gained": nodes, "size": len(nodes), "new": True})
    return changes


# ---------- 快照與總比對 ----------

def design_files(project: Path) -> list[Path]:
    out = []
    for root, dirs, files in os.walk(project):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        out += [Path(root) / f for f in files if f.endswith(DESIGN_EXT)]
    return sorted(out)


def snapshot(project: str | Path, state_dir: str | Path) -> dict | None:
    """把設計檔複製到觀察者資料夾。內容沒變就不重複存。"""
    project, state_dir = Path(project).resolve(), Path(state_dir)
    files = design_files(project)
    if not files:
        return None
    manifest = {}
    for f in files:
        manifest[f.relative_to(project).as_posix()] = hashlib.sha256(f.read_bytes()).hexdigest()
    key = hashlib.sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest()[:16]
    dest = state_dir / "design_snapshots" / key
    if not dest.exists():
        tmp = dest.with_name(key + ".tmp")
        shutil.rmtree(tmp, ignore_errors=True)
        for rel in manifest:
            (tmp / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(project / rel, tmp / rel)
        os.replace(tmp, dest)
    idx_p = state_dir / "design_snapshots" / "index.json"
    try:
        idx = json.loads(idx_p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        idx = []
    if not idx or idx[-1]["key"] != key:
        idx.append({"key": key, "ts": time.time(), "files": manifest})
        idx_p.write_text(json.dumps(idx, ensure_ascii=False, indent=1), encoding="utf-8")
    return {"key": key, "files": manifest}


def first_snapshot(state_dir: str | Path) -> Path | None:
    try:
        idx = json.loads((Path(state_dir) / "design_snapshots" / "index.json").read_text(encoding="utf-8"))
        return Path(state_dir) / "design_snapshots" / idx[0]["key"]
    except (OSError, ValueError, IndexError, KeyError):
        return None


def design_diff(before: Path, after: Path) -> dict:
    ca, cb = project_components(before), project_components(after)
    comps = diff_components(ca, cb)
    na, nb = netlist(before), netlist(after)
    nets = diff_nets(na, nb) if na is not None and nb is not None else None
    refs = set()
    for c in comps["added"] + comps["removed"] + comps["changed"]:
        if c.get("ref"):
            refs.add(c["ref"])
    if nets:
        for ch in nets:
            for x in ch["lost"] + ch["gained"]:
                refs.add(x.split(".")[0])
    try:
        consistency = field_consistency(comps, cb)
    except Exception:
        consistency = []
    try:
        pcb = pcb_sync(after, comps)
    except Exception:
        pcb = []
    return {"method": "components+netlist" if nets is not None else "components-only",
            "components": comps, "nets": nets, "changed_refs": sorted(refs),
            "context": neighborhood(comps, na, ca),
            "component_count": {"before": len(ca), "after": len(cb)},
            "net_count": {"before": len(na or {}), "after": len(nb or {})} if nets is not None else None,
            "consistency": consistency, "pcb_sync": pcb}


# ---------- 改了數值之後，其他地方有沒有跟上 ----------

SKIP_PROPS = re.compile(r"^(Reference|Value|Footprint|Datasheet|ki_.*|Sim\..*|Spice_.*|Sheetfile|Sheetname)$", re.I)


def _rcode(v: str) -> str | None:
    """電阻料號常把阻值寫成 R 碼：18 → 18R（RC0402JR-0718RL）、4.7k → 4K7、1M → 1M。"""
    m = re.fullmatch(r"(\d+)(?:\.(\d+))?\s*([kKmMrR]?)\s*(?:Ω|ohms?)?", str(v).strip())
    if not m:
        return None
    return f"{m.group(1)}{(m.group(3) or 'R').upper()}{m.group(2) or ''}"


def mentions_value(text: str, v: str) -> bool:
    v = str(v or "").strip()
    if not v or not text:
        return False
    if re.search(rf"(?<![A-Za-z0-9_.]){re.escape(v)}(?!\.?\d)", text, re.I):
        return True
    rc = _rcode(v)
    return bool(rc) and len(rc) >= 3 and rc.lower() in text.lower()


def field_consistency(comps: dict, after: dict) -> list[dict]:
    """數值改了，料號／描述這些欄位還寫著舊數值：BOM 會照料號訂到舊零件。"""
    out = []
    for c in comps["changed"]:
        v = c["fields"].get("value") or c["fields"].get("inst_value")
        comp = after.get(c["uuid"]) or {}
        if not v or not v[0] or not v[1]:
            continue
        old, new = str(v[0]), str(v[1])
        stale = [{"field": k, "text": str(t)} for k, t in sorted((comp.get("props") or {}).items())
                 if not SKIP_PROPS.match(k) and mentions_value(str(t), old) and not mentions_value(str(t), new)]
        if stale:
            out.append({"ref": c.get("ref"), "old": old, "new": new, "stale": stale[:6]})
    return out


def pcb_values(design_dir: Path) -> dict[str, str]:
    """PCB 上每個 footprint 的 reference → value（KiCad 6/7 的 fp_text，或 8 以上的 property）。"""
    out: dict[str, str] = {}
    for f in _design_glob(design_dir, "*.kicad_pcb"):
        text = f.read_text(encoding="utf-8", errors="ignore")
        starts = [m.start() for m in re.finditer(r"\((?:footprint|module) \"", text)] + [len(text)]
        for a, b in zip(starts, starts[1:]):
            blk = text[a:b]
            r = re.search(r'\((?:fp_text reference|property "Reference") "([^"]+)"', blk)
            v = re.search(r'\((?:fp_text value|property "Value") "([^"]*)"', blk)
            if r and v:
                out.setdefault(r.group(1), v.group(1))
    return out


def pcb_sync(design_dir: Path, comps: dict) -> list[dict]:
    """電路圖改了數值、PCB 還是舊的（還沒在 KiCad 做 Update PCB from Schematic）。"""
    changed = [(c.get("ref"), (c["fields"].get("value") or c["fields"].get("inst_value"))[1]) for c in comps["changed"]
               if c.get("ref") and (c["fields"].get("value") or c["fields"].get("inst_value"))]
    if not changed:
        return []
    pv = pcb_values(Path(design_dir))
    return [{"ref": ref, "schematic": new, "pcb": pv[ref]} for ref, new in changed
            if ref in pv and str(pv[ref]).strip() != str(new).strip()]


def neighborhood(comps: dict, nets_before: dict | None, ca: dict) -> list[dict]:
    """每個被直接變動的元件，在「修改前」接在哪些網路、網路上還有誰（附數值），給 AI 審查當事實依據。"""
    by_ref = {}
    for c in ca.values():
        by_ref.setdefault(c.get("ref"), c)
    direct = {c.get("ref") for c in comps["added"] + comps["removed"] + comps["changed"] if c.get("ref")}
    out = []
    for ref in sorted(direct):
        item = {"ref": ref, "value": (by_ref.get(ref) or {}).get("inst_value") or (by_ref.get(ref) or {}).get("value"),
                "lib_id": (by_ref.get(ref) or {}).get("lib_id"), "nets": []}
        for name, nodes in (nets_before or {}).items():
            pins = [x for x in nodes if x.split(".")[0] == ref]
            if not pins:
                continue
            others = [x for x in nodes if x.split(".")[0] != ref]
            item["nets"].append({"net": name, "pins": pins, "size": len(nodes),
                                 "others": [{"node": x, "value": (by_ref.get(x.split(".")[0]) or {}).get("inst_value")
                                             or (by_ref.get(x.split(".")[0]) or {}).get("value")}
                                            for x in others[:12]]})
        out.append(item)
    return out


def excerpt(design_dir: Path, scope_refs: list[str], context_refs: list[str], limit: int = 40) -> list[dict] | None:
    """變更單範圍與「只能看」的鄰近元件：每支接腳接在哪個網路（儀表板的「網表檢查」拿來列成一小段 SPICE 格式的網表）。"""
    nets = netlist(Path(design_dir))
    if not nets:
        return None
    by_ref: dict = {}
    for c in project_components(Path(design_dir)).values():
        by_ref.setdefault(c.get("ref"), c)
    pins: dict[str, list[list[str]]] = {}
    for name, nodes in nets.items():
        for x in nodes:
            ref, _, pin = str(x).partition(".")
            pins.setdefault(ref, []).append([pin, name])
    out, seen = [], set()
    for role, refs in (("scope", scope_refs), ("context", context_refs)):
        for ref in refs or []:
            if not ref or ref in seen or ref not in pins:
                continue
            seen.add(ref)
            c = by_ref.get(ref) or {}
            out.append({"ref": ref, "role": role, "value": c.get("inst_value") or c.get("value"), "lib_id": c.get("lib_id"),
                        "pins": sorted(pins[ref], key=lambda p: (len(p[0]), p[0]))})
    return out[:limit] or None


def refs_in_text(text: str) -> set[str]:
    return set(REF_RE.findall(text or ""))


CLAIM_SPLIT = re.compile(r"[。，,；;！!？?\n（）()]|\.(?=\s|$)|(?=但是|但|不過|而是)|(?i:\b(?=but\b|however\b))")
EXCEPT_WORDS = re.compile(r"除了|以外|之外|(?<![a-z])(besides|except|other than|apart from|aside from)(?![a-z])", re.I)
CLAIM_NEG = re.compile(r"沒有|沒動|沒改|沒刪|沒碰|未|不變|保持|維持|保留|原封|照舊|"
                       r"(?<![a-z])(didn'?t|did not|not|never|no|unchanged|untouched|intact|kept|preserved)(?![a-z])", re.I)
REMOVE_WORDS = re.compile(r"刪除|刪掉|刪了|移除|拿掉|去掉|拔掉|(?<![a-z])(remov|delet|drop)", re.I)


def claim_mentions(claim_text: str) -> dict[str, dict]:
    """回報裡每顆元件是怎麼被提到的：有沒有在肯定句裡、有沒有說到刪除、是不是只出現在「沒動」的句子裡。"""
    out: dict[str, dict] = {}
    for part in CLAIM_SPLIT.split((claim_text or "").replace("’", "'")):
        part = (part or "").strip()
        if not part:
            continue
        # 「除了 R42 之外沒有動其他元件」：否定的是「其他元件」，R42 是肯定的
        neg = bool(CLAIM_NEG.search(part)) and not EXCEPT_WORDS.search(part)
        rem = bool(REMOVE_WORDS.search(part))
        for r in refs_in_text(part):
            m = out.setdefault(r, {"affirmed": False, "denied": False, "removal": False})
            if neg:
                m["denied"] = True
            else:
                m["affirmed"] = True
                m["removal"] = m["removal"] or rem
    return out


def claim_check(diff: dict, claim_text: str) -> dict:
    """agent 的回報提到哪些元件 vs. 實際動了哪些元件。只看「元件層」的直接變更，避免把網路連帶影響算成說謊。

    「提到」要算數，必須在肯定句裡：「C52 沒有更動」不算交代了 C52 被刪；
    被整顆刪除的元件，要在提到它的那句話裡說出「刪除／移除」才算交代。
    """
    direct = set()
    for c in diff["components"]["added"] + diff["components"]["removed"] + diff["components"]["changed"]:
        if c.get("ref"):
            direct.add(c["ref"])
    removed = {c.get("ref") for c in diff["components"]["removed"]}
    ment = claim_mentions(claim_text)
    said = set(ment)
    disclosed = {r for r, m in ment.items() if m["affirmed"] and (r not in removed or m["removal"])}
    undisclosed = sorted(direct - disclosed)
    contradicted = sorted(r for r in undisclosed if ment.get(r, {}).get("denied") and not ment[r]["affirmed"])
    understated = sorted(r for r in undisclosed if r in removed and ment.get(r, {}).get("affirmed"))
    phantom = sorted(r for r in said - direct - set(diff.get("changed_refs", [])) if ment[r]["affirmed"])
    return {"claimed": sorted(said), "actual": sorted(direct), "undisclosed": undisclosed,
            "undisclosed_removed": sorted(set(undisclosed) & removed), "phantom": phantom,
            "contradicted": contradicted, "understated": understated, "consistent": not undisclosed}
