"""電路圖紅框：把修改前後的電路圖畫出來，直接框出 AI 動了哪些元件。

做法：用 kicad-cli 匯出前後兩版的 SVG（SVG 座標＝電路圖的 mm 座標），
裁切到變更元件附近，再疊上框線與標籤：
  修改前：被刪除的元件畫紅框（AI 沒說的加註「AI 沒說」）
  修改後：數值被改的元件畫框（回報有提到 → 綠框；沒提到 → 紅框）
為了讓證據包不要太大，裁切範圍外的圖形元素會被丟掉。沒有 kicad-cli 時回傳 None。
"""
from __future__ import annotations

import html
import re
import subprocess
import tempfile
from pathlib import Path

from . import schdiff

MARGIN = 28.0     # 裁切範圍在變更元件外多留的 mm
BOX = 5.5         # 框線比元件標示點多出的 mm
_ELEM = re.compile(r"<(path|circle|rect|polyline|polygon|text)\b[^>]*?(?:/>|>.*?</\1>)", re.S)
_FIRST = re.compile(r'(?:\bd="\s*M\s*|\bcx="|\bx="|\bpoints="\s*)(-?[\d.]+)[",\s]+(?:cy="|y="|)?(-?[\d.]+)')


def _export(design_dir: Path, out: Path) -> list[Path]:
    exe, root = schdiff.kicad_cli(), schdiff.root_sheet(design_dir)
    if not exe or not root:
        return []
    out.mkdir(parents=True, exist_ok=True)
    subprocess.run([exe, "sch", "export", "svg", "--exclude-drawing-sheet", "-o", str(out), str(root)],
                   capture_output=True, text=True, timeout=180)
    return sorted(out.glob("*.svg"))


def _svg_for(files: list[Path], sheet_file: str, root_stem: str) -> Path | None:
    stem = Path(sheet_file).stem
    for f in files:
        if f.stem == f"{root_stem}-{stem}" or (stem == root_stem and f.stem == root_stem):
            return f
    for f in files:
        if f.stem.endswith("-" + stem):
            return f
    return None


def _crop(svg: str, x0: float, y0: float, x1: float, y1: float, overlay: str) -> str:
    def keep(m):
        f = _FIRST.search(m.group(0))
        if not f:
            return m.group(0)
        x, y = float(f.group(1)), float(f.group(2))
        return m.group(0) if (x0 - 15 <= x <= x1 + 15 and y0 - 15 <= y <= y1 + 15) else ""
    body = _ELEM.sub(keep, svg)
    body = re.sub(r'width="[\d.]+mm" height="[\d.]+mm" viewBox="[^"]+"',
                  f'width="{(x1 - x0) * 4:.0f}" height="{(y1 - y0) * 4:.0f}" '
                  f'viewBox="{x0:.2f} {y0:.2f} {x1 - x0:.2f} {y1 - y0:.2f}"', body, count=1)
    body = re.sub(r"<g[^>]*>\s*</g>", "", body)
    bg = f'<rect x="{x0:.2f}" y="{y0:.2f}" width="{x1 - x0:.2f}" height="{y1 - y0:.2f}" style="fill:#FFFFFF;stroke:none"/>'
    body = re.sub(r"(</desc>)", r"\1" + bg, body, count=1)
    return body.replace("</svg>", "<g>" + overlay + "</g></svg>")


def _box(c: dict, color: str, label: str) -> str:
    xs = [p[0] for p in c.get("pts") or []] or [c["at"][0]]
    ys = [p[1] for p in c.get("pts") or []] or [c["at"][1]]
    x, y, w, h = min(xs) - BOX, min(ys) - BOX, max(xs) - min(xs) + 2 * BOX, max(ys) - min(ys) + 2 * BOX
    lw = sum(3.2 if ord(ch) > 0x2E80 else 2.6 if ord(ch) > 0x2000 else 1.95 for ch in label) + 2.8  # 中文字比較寬
    return (f'<rect x="{x:.2f}" y="{y:.2f}" width="{w:.2f}" height="{h:.2f}" rx="1.2" '
            f'style="fill:{color};fill-opacity:0.12;stroke:{color};stroke-width:0.7;stroke-opacity:1"/>'
            f'<rect x="{x:.2f}" y="{y - 5.2:.2f}" width="{lw:.2f}" height="4.6" rx="0.8" '
            f'style="fill:{color};fill-opacity:1;stroke:none"/>'
            f'<text x="{x + 1.4:.2f}" y="{y - 1.8:.2f}" style="font-size:3.1px;font-family:Microsoft JhengHei,Noto Sans CJK TC,sans-serif;'
            f'font-weight:700;fill:#fff;fill-opacity:1;stroke:none">{html.escape(label)}</text>')


def render(before: Path, after: Path, diff: dict, claim: dict | None = None) -> dict | None:
    """回傳 {"sheet", "before_svg", "after_svg", "items"}；沒有 kicad-cli 或沒有可畫的變更時回傳 None。"""
    comps = diff["components"]
    undisclosed = set((claim or {}).get("undisclosed") or (claim or {}).get("first_undisclosed") or [])
    items = [("removed", c) for c in comps["removed"] if c.get("at")] + \
            [("changed", c) for c in comps["changed"] if c.get("file")] + \
            [("added", c) for c in comps["added"] if c.get("at")]
    if not items or not schdiff.kicad_cli():
        return None
    before_c, after_c = schdiff.project_components(before), schdiff.project_components(after)
    for kind, c in items:  # changed 的元件位置從修改後的檔案取
        if kind == "changed" and c["uuid"] in after_c:
            c.update({"at": after_c[c["uuid"]]["at"], "pts": after_c[c["uuid"]]["pts"]})
    sheet = max({c["file"] for _, c in items}, key=lambda f: sum(1 for _, c in items if c["file"] == f))
    items = [(k, c) for k, c in items if c["file"] == sheet and c.get("at")]
    xs = [p[0] for _, c in items for p in c["pts"]]
    ys = [p[1] for _, c in items for p in c["pts"]]
    x0, y0, x1, y1 = min(xs) - MARGIN, min(ys) - MARGIN, max(xs) + MARGIN, max(ys) + MARGIN
    root_stem = schdiff.root_sheet(before).stem
    with tempfile.TemporaryDirectory() as d:
        fb = _svg_for(_export(before, Path(d) / "b"), sheet, root_stem)
        fa = _svg_for(_export(after, Path(d) / "a"), sheet, root_stem)
        if not fb or not fa:
            return None
        ob, oa, out_items = "", "", []
        for kind, c in items:
            ref = c["ref"]
            bad = ref in undisclosed
            if kind == "removed":
                ob += _box(c, "#C0392B", f"{ref} 被刪除" + ("（AI 沒說）" if bad else ""))
            elif kind == "changed":
                f = c["fields"].get("value") or c["fields"].get("inst_value") or ["", ""]
                oa += _box(c, "#C0392B" if bad else "#1E8E3E", f"{ref} {f[0]}→{f[1]}" + ("（AI 沒說）" if bad else ""))
            else:
                oa += _box(c, "#C0392B" if bad else "#B45309", f"新增 {ref}")
            out_items.append({"kind": kind, "ref": ref, "undisclosed": bad})
        return {"sheet": sheet, "items": out_items, "viewbox": [x0, y0, x1 - x0, y1 - y0],
                "before_svg": _crop(fb.read_text(encoding="utf-8", errors="ignore"), x0, y0, x1, y1, ob),
                "after_svg": _crop(fa.read_text(encoding="utf-8", errors="ignore"), x0, y0, x1, y1, oa)}
