"""設計快照的 ZK 承諾：格號表（專案層級、只增不改）與每份快照的 Poseidon Merkle 根。"""
from __future__ import annotations

import json
from pathlib import Path

from . import schdiff, zkp


def _slots_path(state_dir: Path) -> Path:
    return Path(state_dir) / "zk_slots.json"


def load_slots(state_dir: str | Path) -> dict[str, int]:
    try:
        return json.loads(_slots_path(Path(state_dir)).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def snapshot_dir(state_dir: str | Path, key: str) -> Path:
    p = Path(state_dir) / "design_snapshots" / key
    if not p.exists():  # 服務模式：開單快照由 hook 存在專案的 .sinotary/eco/（見 eco.eco_dir）
        from .eco import eco_dir
        alt = eco_dir(state_dir) / "design_snapshots" / key
        if alt.exists():
            return alt
    return p


def _snapshot_nets(snap: Path) -> dict[str, list[str]] | None:
    """快照的 netlist。和開單時（eco._design_facts）共用同一個快取檔，快照不會再變，所以算一次就好。"""
    cache = snap.parent / f"{snap.name}.netlist.json"
    try:
        return json.loads(cache.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        pass
    nets = schdiff.netlist(snap)
    if nets is not None:
        try:
            cache.write_text(json.dumps(nets), encoding="utf-8")
        except OSError:
            pass
    return nets


def zk_components(design_dir: str | Path, snapshot: bool = False,
                  wiring: bool | None = None) -> tuple[dict[str, dict], str]:
    """證明用的元件表與 scheme。

    有 netlist（kicad-cli）時，把每支腳所在的網路放進元件紀錄（scheme 帶 +pin-nets）。
    wiring=False：強制不放（對應舊的、只含元件層的承諾）；None：有 netlist 就放；True：要放，拿不到 netlist 就退回不放。
    承諾與證明都必須走這個函式，兩邊的葉子才會一致。
    """
    design_dir = Path(design_dir)
    comps = schdiff.project_components(design_dir)
    if wiring is False:
        return comps, zkp.SCHEME
    nets = _snapshot_nets(design_dir) if snapshot else schdiff.netlist(design_dir)
    if nets is None:
        return comps, zkp.SCHEME
    return zkp.with_pins(comps, nets), zkp.SCHEME_PINS


def commit_snapshot(state_dir: str | Path, key: str) -> dict | None:
    """回傳 {"root", "n_slots", "n_assigned", "scheme"}；結果快取在快照旁邊。格號表只會往後加，所以舊快照的根不會變。"""
    state_dir = Path(state_dir)
    snap = snapshot_dir(state_dir, key)
    if not snap.exists():
        return None
    cache = state_dir / "design_snapshots" / f"{key}.zk.json"
    comps, scheme = zk_components(snap, snapshot=True)
    slots = load_slots(state_dir)
    new_slots = zkp.extend_slots(slots, comps) if slots else zkp.assign_slots(comps)
    if new_slots != slots:
        _slots_path(state_dir).write_text(json.dumps(new_slots), encoding="utf-8")
    try:
        c = json.loads(cache.read_text(encoding="utf-8"))
        # 空格的承諾與格號表大小無關，所以根不會因為後來加了格號而改變；但 scheme 不同（有無接線）就要重算
        if c.get("root") and c.get("scheme", zkp.SCHEME) == scheme:
            return c
    except (OSError, ValueError):
        pass
    salt = zkp.project_salt(state_dir)
    c = {"root": str(zkp.merkle_root(zkp.leaves_for(salt, new_slots, comps))), "n_slots": zkp.N_SLOTS,
         "n_assigned": len(new_slots), "scheme": scheme}
    try:
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_text(json.dumps(c), encoding="utf-8")
    except OSError:
        pass
    return c
