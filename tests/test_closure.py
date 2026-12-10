# -*- coding: utf-8 -*-
"""結案語意回歸：接腳在大網之間移動、拆網、只准改值卻換封裝／DNP。"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sinotary import eco, schdiff  # noqa: E402

fails = 0


def check(name, cond):
    global fails
    print(("✓ " if cond else "✗ ") + name)
    if not cond:
        fails += 1


VCC = [f"U{i}.1" for i in range(61)]

# 1. 接腳從 GND 移到大型電源網路
d = schdiff.diff_nets({"GND": ["C1.1", "R9.2"], "VCC": VCC}, {"GND": ["R9.2"], "VCC": VCC + ["C1.1"]})
check("接腳從 GND 移到大網：列出移動的腳",
      any("C1.1" in n["lost"] for n in d) and any("C1.1" in n["gained"] for n in d))

# 2. 兩條大網互移
A = [f"A{i}.1" for i in range(70)]
B = [f"B{i}.1" for i in range(70)]
d = schdiff.diff_nets({"VA": A, "VB": B}, {"VA": A[1:], "VB": B + [A[0]]})
check("兩條大網互移：列出移動的腳", any(A[0] in n["lost"] for n in d) and any(A[0] in n["gained"] for n in d))

# 3. 只改自動網名、接點相同＝電氣等價
d = schdiff.diff_nets({"Net-(R1-Pad1)": ["R1.1", "C1.1"], "GND": ["C1.2", "R9.2"]},
                      {"Net-(C1-Pad1)": ["R1.1", "C1.1"], "GND": ["C1.2", "R9.2"]})
check("只改自動網名：不算變更", d == [])

# 4. 大網沒變：不洗版
d = schdiff.diff_nets({"GND": ["C1.2", "R9.2"], "VCC": VCC}, {"GND": ["C1.2", "R9.2"], "VCC": list(VCC)})
check("大網沒變：沒有任何項目", d == [])

# 5. 大網整條消失：仍列出消失的腳
d = schdiff.diff_nets({"VCC": VCC, "GND": ["R9.2"]}, {"GND": ["R9.2"]})
check("大網整條消失：列出消失的腳", any(len(n["lost"]) == len(VCC) for n in d))

ECO = {"id": "T-1", "scope": [{"ref": "R1"}], "actions": ["value"], "amendments": []}


def comps(changed=(), removed=(), added=()):
    return {"changed": list(changed), "removed": list(removed), "added": list(added)}


# 6. 拆網：只准改值的單要判越界
nets = schdiff.diff_nets({"N1": ["R1.1", "R2.1", "C1.1", "U1.3"]},
                         {"N1": ["R1.1", "R2.1"], "N2": ["C1.1", "U1.3"]})
r = eco.settle(dict(ECO), {"components": comps(), "nets": nets})
check("拆網：結案判越界", r["ok"] is False and any(o["kind"] == "rewire" for o in r["outside"]) and r["net_changes"] >= 1)

# 7. 接腳移到大網：結案判越界
nets = schdiff.diff_nets({"GND": ["C1.1", "R9.2"], "VCC": VCC}, {"GND": ["R9.2"], "VCC": VCC + ["C1.1"]})
r = eco.settle(dict(ECO), {"components": comps(), "nets": nets})
check("接腳移到大網：結案判越界", r["ok"] is False and any(o["kind"] == "rewire" for o in r["outside"]))

# 8. 只准改值：改值在範圍內
r = eco.settle(dict(ECO), {"components": comps([{"ref": "R1", "fields": {"value": ("18", "22")}}]), "nets": []})
check("值准：改值在範圍內", r["ok"] is True and bool(r["within"]) and r["within"][0]["kind"] == "value")

# 9. 只准改值：換封裝判越界
r = eco.settle(dict(ECO), {"components": comps([{"ref": "R1", "fields": {"footprint": ("R_0402", "R_0603")}}]), "nets": []})
check("值准、封裝拒", r["ok"] is False and any(o["kind"] == "footprint" for o in r["outside"]))

# 10. 只准改值：DNP 判越界
r = eco.settle(dict(ECO), {"components": comps([{"ref": "R1", "fields": {"dnp": (False, True)}}]), "nets": []})
check("值准、DNP 拒", r["ok"] is False and any(o["kind"] == "dnp" for o in r["outside"]))

# 11. 同時改值＋換封裝：逐欄判定
r = eco.settle(dict(ECO), {"components": comps([{"ref": "R1", "fields": {"value": ("18", "22"), "footprint": ("R_0402", "R_0603")}}]), "nets": []})
check("同時改值與封裝：值在範圍內、封裝越界",
      r["ok"] is False and any(w["kind"] == "value" for w in r["within"]) and any(o["kind"] == "footprint" for o in r["outside"]))

print("結案語意回歸測試全部通過（11 項）" if not fails else f"{fails} 項失敗")
sys.exit(1 if fails else 0)
