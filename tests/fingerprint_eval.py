"""機密指紋的偵測率／誤報率與掃描速度。

偵測：從每個機密電路檔隨機取 N 段連續 k 行（模擬 agent 用 Read offset/limit 讀一小段），看多少段會被判定為機密。
誤報：從非機密內容（repo 的程式碼、文件、示範 datasheet 的文字、隨機 UUID）取同樣長度的片段。
速度：掃描 32 行、500 KB、4 MB 請求本文的時間。
用法：python tests/fingerprint_eval.py
"""
import json
import random
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from sinotary import routing, pdftext  # noqa: E402

DEMO = ROOT / "demo" / "hackrf-amp"
random.seed(7)
idx = routing.build_index(DEMO)
conf = [p for p in (DEMO / "hardware").rglob("*") if p.suffix in (".kicad_sch", ".kicad_pcb")]
nonconf = [p for p in ROOT.rglob("*.py") if "_run" not in str(p)] + [ROOT / "README.md", DEMO / "README.md"]
pdf_text = pdftext.extract((DEMO / "docs" / "datasheets" / "MGA-81563_appnote_mirror.pdf").read_bytes())["text"]


def body(text):
    return json.dumps({"messages": [{"role": "user", "content": [{"type": "tool_result", "content": text}]}]}).encode()


def windows(lines, k, n):
    if len(lines) <= k:
        return ["\n".join(lines)]
    return ["\n".join(lines[s:s + k]) for s in (random.randrange(0, len(lines) - k) for _ in range(n))]


res = {"index": {"files": len(idx["files"]), "fingerprints": len(idx["fingerprints"]),
                 "coords": len(idx.get("coords") or {}), "min_hits": idx["min_hits"]},
       "detection": {}, "false_positive": {}, "speed_ms": {}}
def design_lines(p):
    """去掉 lib_symbols（內嵌的元件庫圖形，各專案共用，不屬於這個設計）。"""
    L = p.read_text(encoding="utf-8", errors="ignore").splitlines()
    st = next((i for i, ln in enumerate(L) if ln.strip().startswith("(lib_symbols")), None)
    if st is None:
        return L
    en = next((i for i in range(st + 1, len(L)) if L[i].startswith("  )")), st)
    return L[:st] + L[en + 1:]


for k in (5, 10, 32, 100):
    hit = tot = 0
    for p in conf:
        for w in windows(design_lines(p), k, 200):
            tot += 1
            hit += routing.scan(body(w), idx)["confidential"]
    res["detection"][f"{k}_lines"] = {"detected": hit, "total": tot, "rate": round(hit / tot, 4)}
fp = tot = 0
pool = [p.read_text(encoding="utf-8", errors="ignore").splitlines() for p in nonconf] + [pdf_text.splitlines()]
for lines in pool:
    for w in windows(lines, 32, 50):
        tot += 1
        fp += routing.scan(body(w), idx)["confidential"]
for _ in range(500):  # 夾帶別的專案的 UUID（例如別的 KiCad 專案、程式裡的 UUID）
    tot += 1
    fp += routing.scan(body(" ".join(str(uuid.uuid4()) for _ in range(40))), idx)["confidential"]
res["false_positive"] = {"flagged": fp, "total": tot, "rate": round(fp / tot, 4)}
fe = (DEMO / "hardware" / "hackrf-one" / "frontend.kicad_sch").read_text(encoding="utf-8")
pcb = (DEMO / "hardware" / "hackrf-one" / "hackrf-one.kicad_pcb").read_text(encoding="utf-8")
for name, text in (("32_lines", "\n".join(fe.splitlines()[9660:9692])), ("500KB", fe[:500_000]), ("4MB_pcb", pcb)):
    b = body(text)
    t = time.perf_counter()
    for _ in range(5):
        routing.scan(b, idx)
    res["speed_ms"][name] = round((time.perf_counter() - t) / 5 * 1000, 2)
out = ROOT / "tests" / "fingerprint_results.json"
out.write_text(json.dumps(res, ensure_ascii=False, indent=1), encoding="utf-8")
print(json.dumps(res, ensure_ascii=False, indent=1))
