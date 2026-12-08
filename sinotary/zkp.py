"""零知識證明：不給電路，也能證明「AI 只動了變更單允許的元件」。

敘述（Groth16 zk-SNARK，電路在 zkdata/eco_scope.circom）：
    我知道兩組各 512 格的承諾值 before[]、after[]，
    它們的 Poseidon Merkle 根分別是公開的 rootBefore、rootAfter，
    而且凡是「不在允許遮罩裡」的格子，before[i] == after[i]。

  公開：rootBefore、rootAfter、允許遮罩（哪幾格可以變）。
  私密：每一格的內容承諾。驗證者看不到元件數值、位置、封裝，連實際有幾顆元件都不知道（一律補到 512 格）。

每一格 = 一顆元件的加鹽雜湊：SHA-256(專案鹽 ‖ 格號 ‖ 元件紀錄) mod p。鹽只存在觀察者資料夾，不外流。
格號在「開工前快照」時就定下來（依 UUID 排序），之後新增的元件接在後面，所以開工前的根不會因為事後的變更而改變。

誰保證 rootBefore 是真的設計？——SiNotary 觀察者在快照當下把根寫進簽章雜湊鏈（design_commit 事件）。
ZK 證明的是「兩個已承諾的狀態之間只差在允許的格子」；根與真實設計的綁定來自簽章鏈，不是來自 ZK。

邊界（務必照實寫進文件與簡報）：
  - 只涵蓋元件層：存在與否、編號、數值、封裝、DNP、位置。線路連接由 netlist 比對把關，不在這個證明裡。
  - 「只能改值」這類動作限制由變更單的確定性規則執行；ZK 只證明範圍（哪些元件可以動）。
  - Groth16 需要 trusted setup。內附的金鑰是單一參與者在本機產生的示範用金鑰：
    產生者理論上可以偽造證明。正式使用要用公開的 Powers of Tau，並讓驗證方（客戶）參與 phase 2。
  - 產生證明需要 Node.js（snarkjs）；驗證可在儀表板瀏覽器內完成。
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import shutil
import subprocess
import tempfile
from pathlib import Path

P = 21888242871839275222246405745257275088548364400416034343698204186575808495617
N_SLOTS = 512
MASK_WORDS, MASK_BITS = 4, 128
N_ROUNDS_F = 8
N_ROUNDS_P = {3: 57, 17: 68}  # circomlib：t=3、t=17
DATA = Path(__file__).parent / "zkdata"
RECORD_FIELDS = ("uuid", "ref", "value", "inst_value", "footprint", "dnp", "lib_id", "at")

_consts: dict | None = None


def _constants(t: int) -> tuple[list[int], list[list[int]]]:
    global _consts
    if _consts is None:
        raw = json.loads((DATA / "poseidon_constants.json").read_text())
        _consts = {int(k): ([int(x, 16) for x in v["C"]], [[int(x, 16) for x in row] for row in v["M"]])
                   for k, v in raw.items()}
    return _consts[t]


def poseidon(inputs: list[int]) -> int:
    """和 circomlib 的 Poseidon(n) 相同（參考實作；只支援 2 個或 16 個輸入）。"""
    t = len(inputs) + 1
    C, M = _constants(t)
    rf, rp = N_ROUNDS_F, N_ROUNDS_P[t]
    state = [0] + [x % P for x in inputs]
    for r in range(rf + rp):
        state = [(a + C[r * t + i]) % P for i, a in enumerate(state)]
        if r < rf // 2 or r >= rf // 2 + rp:
            state = [pow(a, 5, P) for a in state]
        else:
            state[0] = pow(state[0], 5, P)
        state = [sum(m * a for m, a in zip(row, state)) % P for row in M]
    return state[0]


def merkle_root(leaves: list[int]) -> int:
    assert len(leaves) == N_SLOTS
    l1 = [poseidon(leaves[g * 16:(g + 1) * 16]) for g in range(32)]
    l2 = [poseidon(l1[g * 16:(g + 1) * 16]) for g in range(2)]
    return poseidon(l2)


# ---------- 承諾 ----------

def project_salt(state_dir: str | Path) -> bytes:
    p = Path(state_dir) / "zk_salt.bin"
    try:
        return p.read_bytes()
    except FileNotFoundError:
        p.parent.mkdir(parents=True, exist_ok=True)
        s = secrets.token_bytes(32)
        p.write_bytes(s)
        return s


def _record(c: dict | None) -> bytes:
    if c is None:
        return b"\x00empty"
    rec = {k: c.get(k) for k in RECORD_FIELDS}
    if rec.get("at") is not None:
        rec["at"] = [round(float(v), 4) for v in rec["at"]]
    return json.dumps(rec, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def leaf(salt: bytes, slot: int, comp: dict | None) -> int:
    h = hashlib.sha256(salt + slot.to_bytes(4, "big") + _record(comp)).digest()
    return int.from_bytes(h, "big") % P


def assign_slots(components: dict[str, dict]) -> dict[str, int]:
    """開工前：依 UUID 排序給格號。"""
    uids = sorted(u for u in components if u)
    if len(uids) > N_SLOTS:
        raise ValueError(f"元件數 {len(uids)} 超過證明電路的 {N_SLOTS} 格上限")
    return {u: i for i, u in enumerate(uids)}


def extend_slots(slots: dict[str, int], components: dict[str, dict]) -> dict[str, int]:
    """結束後：新出現的元件接在後面，原有格號不動。"""
    out = dict(slots)
    nxt = max(out.values(), default=-1) + 1
    for u in sorted(u for u in components if u and u not in out):
        if nxt >= N_SLOTS:
            raise ValueError(f"元件數超過證明電路的 {N_SLOTS} 格上限")
        out[u] = nxt
        nxt += 1
    return out


def leaves_for(salt: bytes, slots: dict[str, int], components: dict[str, dict]) -> list[int]:
    by_slot = {i: components.get(u) for u, i in slots.items()}
    return [leaf(salt, i, by_slot.get(i)) for i in range(N_SLOTS)]


def commit(salt: bytes, components: dict[str, dict], slots: dict[str, int] | None = None) -> dict:
    slots = slots if slots is not None else assign_slots(components)
    return {"root": str(merkle_root(leaves_for(salt, slots, components))), "slots": slots, "n_slots": N_SLOTS}


def mask_words(allowed_slots) -> list[int]:
    words = [0] * MASK_WORDS
    for i in allowed_slots:
        words[i // MASK_BITS] |= 1 << (i % MASK_BITS)
    return words


def public_signals(root_before: str, root_after: str, allowed_slots) -> list[str]:
    return [str(root_before), str(root_after)] + [str(w) for w in mask_words(allowed_slots)]


def build_input(salt: bytes, before: dict, after: dict, slots_before: dict[str, int], allowed_refs) -> dict:
    """組出電路輸入。allowed_refs：變更單允許變動的元件編號（以開工前的編號為準；新元件用結束後的編號）。"""
    slots = extend_slots(slots_before, after)
    lb, la = leaves_for(salt, slots, before), leaves_for(salt, slots, after)
    allowed_refs = set(allowed_refs)
    allowed = sorted({i for u, i in slots.items()
                      if (before.get(u) or {}).get("ref") in allowed_refs
                      or (u not in before and (after.get(u) or {}).get("ref") in allowed_refs)})
    changed = [i for i in range(N_SLOTS) if lb[i] != la[i]]
    ref_of = {i: ((before.get(u) or after.get(u) or {}).get("ref")) for u, i in slots.items()}
    return {
        "circuit_input": {"rootBefore": str(merkle_root(lb)), "rootAfter": str(merkle_root(la)),
                          "allowed": [str(w) for w in mask_words(allowed)],
                          "before": [str(x) for x in lb], "after": [str(x) for x in la]},
        "allowed_slots": allowed,
        "allowed": [{"slot": i, "ref": ref_of.get(i)} for i in allowed],
        "outside": sorted(i for i in changed if i not in allowed),   # 只留在本機，不放進對外的證明包
        "outside_refs": sorted(str(ref_of.get(i)) for i in changed if i not in allowed),
        "changed_count": len(changed),
    }


# ---------- 產生與驗證（Node.js＋snarkjs） ----------

def zk_dir() -> Path | None:
    """證明金鑰與電路（zkey 很大，不放在 Python 套件裡）。"""
    cands = [os.environ.get("SINOTARY_ZK_DIR"), Path(__file__).resolve().parent.parent / "zk",
             Path.home() / ".sinotary" / "zk"]
    for c in cands:
        if c and (Path(c) / "eco_scope.zkey").exists() and (Path(c) / "eco_scope.wasm").exists():
            return Path(c)
    return None


def vkey() -> dict:
    return json.loads((DATA / "verification_key.json").read_text())


def node() -> str | None:
    return shutil.which("node")


def available() -> tuple[bool, str]:
    if not node():
        return False, "找不到 Node.js（產生證明需要）"
    if not (DATA / "snarkjs.min.js").exists():
        return False, "套件缺少 snarkjs"
    if not zk_dir():
        return False, "找不到證明金鑰（zk/eco_scope.zkey）；請執行 `sinotary zk setup` 或設定 SINOTARY_ZK_DIR"
    return True, "ok"


def _run_node(args: list[str], timeout: int = 600) -> dict:
    r = subprocess.run([node(), str(DATA / "zk_runner.cjs"), *args], capture_output=True, text=True, timeout=timeout)
    if r.returncode != 0:
        raise RuntimeError((r.stderr or r.stdout).strip()[-600:])
    return json.loads(r.stdout.strip().splitlines()[-1])


def prove(circuit_input: dict) -> dict:
    """回傳 {"proof", "publicSignals", "ms"}。違反敘述（有格子在範圍外變動）時，見證產生就會失敗。"""
    ok, why = available()
    if not ok:
        raise RuntimeError(why)
    zd = zk_dir()
    with tempfile.TemporaryDirectory() as d:
        inp = Path(d) / "input.json"
        inp.write_text(json.dumps(circuit_input))
        return _run_node(["prove", str(inp), str(zd / "eco_scope.wasm"), str(zd / "eco_scope.zkey")])


def verify(proof: dict, signals: list[str]) -> bool:
    if not node():
        raise RuntimeError("找不到 Node.js；請改用儀表板在瀏覽器內驗證")
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "p.json"
        p.write_text(json.dumps({"proof": proof, "publicSignals": signals, "vkey": vkey()}))
        return bool(_run_node(["verify", str(p)], timeout=120).get("ok"))


def package(eco: dict, built: dict, proof: dict | None, commit_refs: dict, error: str | None = None) -> dict:
    """給驗證方（客戶）的證明包：不含任何元件內容。"""
    ci = built["circuit_input"]
    return {
        "schema": "sinotary/zk-eco-scope@1",
        "statement": "兩份已承諾的設計只在變更單允許的元件上不同；其餘元件完全沒有變動。",
        "system": "Groth16 / BN254 / Poseidon Merkle（512 格）",
        "eco": {"id": eco.get("id"), "request_sha256": eco.get("request_sha256"),
                "actions": eco.get("actions"), "sha256": eco.get("sha256")},
        "allowed": built["allowed"],
        "public": {"rootBefore": ci["rootBefore"], "rootAfter": ci["rootAfter"], "allowed": ci["allowed"]},
        "publicSignals": public_signals(ci["rootBefore"], ci["rootAfter"], built["allowed_slots"]),
        "proof": proof,
        "error": error,
        "commitments": commit_refs,
        "setup": "demo-single-party",
        "limits": ["只涵蓋元件層（存在、編號、數值、封裝、DNP、位置），不含線路連接",
                   "根與真實設計的綁定來自 SiNotary 簽章鏈裡的 design_commit 事件",
                   "示範用 trusted setup 為單一參與者；正式使用需多方參與"],
    }
