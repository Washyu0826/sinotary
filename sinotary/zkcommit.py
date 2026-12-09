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


def commit_snapshot(state_dir: str | Path, key: str) -> dict | None:
    """回傳 {"root", "n_slots"}；結果快取在快照旁邊。格號表只會往後加，所以舊快照的根不會變。"""
    state_dir = Path(state_dir)
    snap = snapshot_dir(state_dir, key)
    if not snap.exists():
        return None
    cache = state_dir / "design_snapshots" / f"{key}.zk.json"
    comps = schdiff.project_components(snap)
    slots = load_slots(state_dir)
    new_slots = zkp.extend_slots(slots, comps) if slots else zkp.assign_slots(comps)
    if new_slots != slots:
        _slots_path(state_dir).write_text(json.dumps(new_slots), encoding="utf-8")
    try:
        c = json.loads(cache.read_text(encoding="utf-8"))
        if c.get("n_assigned") == len(new_slots) or c.get("root"):
            return c  # 空格的承諾與格號表大小無關，所以根不會因為後來加了格號而改變
    except (OSError, ValueError):
        pass
    salt = zkp.project_salt(state_dir)
    c = {"root": str(zkp.merkle_root(zkp.leaves_for(salt, new_slots, comps))), "n_slots": zkp.N_SLOTS,
         "n_assigned": len(new_slots)}
    cache.write_text(json.dumps(c), encoding="utf-8")
    return c
