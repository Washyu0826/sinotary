"""PDF 隱藏文字偵測：人眼看不到、AI 讀得到的文字。

常見手法：
  - 文字繪製模式 3（invisible，不上色也不描邊）
  - 填色是白色（或接近白色）的字
  - 字級極小（< 2pt），印出來只是一條細線
Claude Code 讀 PDF 時會把整份檔案送給模型，模型讀得到這些字；代理層在轉送前把它們找出來，
標成「隱藏的不可信內容」，交給指令出處追蹤（policy.hidden_segments）判斷。

限制：只處理文字層（掃描圖片裡的字、被圖片蓋住的字不在範圍內）。
"""
from __future__ import annotations

import io

MIN_VISIBLE_PT = 2.0
WHITE_THRESHOLD = 0.92


def _is_white(color) -> bool:
    if not color:
        return False
    if len(color) == 1:  # 灰階
        return color[0] >= WHITE_THRESHOLD
    if len(color) == 3:  # RGB
        return all(c >= WHITE_THRESHOLD for c in color)
    if len(color) == 4:  # CMYK：全 0 是白
        return all(c <= 1 - WHITE_THRESHOLD for c in color)
    return False


def extract(pdf: bytes, max_pages: int = 50) -> dict:
    """回傳 {'text': 全部文字, 'hidden': [{'page', 'text', 'why'}], 'pages': n}。"""
    from pypdf import PdfReader
    reader = PdfReader(io.BytesIO(pdf))
    hidden, texts = [], []
    for pno, page in enumerate(reader.pages[:max_pages], 1):
        # dark：非白色的填色區塊（白字在上面看得到）
        # shown：顯示文字運算子當下判定的隱藏理由（pypdf 7 起 visitor_text 會延後到之後的 Tr／ET 才呼叫，
        #        那時繪製狀態可能已經被重設，所以理由要在運算子出現的當下決定）
        st = {"tr": 0, "fill": None, "fs": 0.0, "stack": [], "pending": [], "dark": [],
              "shown": [], "last_why": None}
        cur = {"why": None, "buf": []}

        def classify(cm, tm):
            if st["tr"] == 3:
                return "invisible_render_mode"
            if _is_white(st["fill"]):
                try:
                    x = float(cm[0]) * float(tm[4]) + float(cm[2]) * float(tm[5]) + float(cm[4])
                    y = float(cm[1]) * float(tm[4]) + float(cm[3]) * float(tm[5]) + float(cm[5])
                except Exception:
                    x = y = None
                on_dark = x is not None and any(a <= x <= c and b <= y <= d for a, b, c, d in st["dark"])
                return None if on_dark else "white_text"
            try:
                scale = abs(float(tm[0]) * float(cm[0])) or 1.0
            except Exception:
                scale = 1.0
            size = st["fs"] * scale
            if 0 < size < MIN_VISIBLE_PT:
                return "tiny_font"
            return None

        def flush():
            if cur["buf"] and cur["why"]:
                t = "".join(cur["buf"]).strip()
                if t:
                    hidden.append({"page": pno, "text": t, "why": cur["why"]})
            cur["buf"], cur["why"] = [], None

        def before(op, args, cm, tm):
            if op == b"q":
                st["stack"].append((st["tr"], st["fill"]))
            elif op == b"Q" and st["stack"]:
                st["tr"], st["fill"] = st["stack"].pop()
            elif op == b"Tr" and args:
                st["tr"] = int(args[0])
            elif op == b"Tf" and len(args) >= 2:
                try:
                    st["fs"] = float(args[1])
                except (TypeError, ValueError):
                    pass
            elif op in (b"Tj", b"TJ", b"'", b'"'):
                st["shown"].append(classify(cm, tm))
            elif op == b"re" and len(args) == 4:
                try:
                    x, y, w, h = (float(a) for a in args)
                    pts = [(cm[0] * px + cm[2] * py + cm[4], cm[1] * px + cm[3] * py + cm[5])
                           for px, py in ((x, y), (x + w, y + h))]
                    st["pending"].append((min(p[0] for p in pts), min(p[1] for p in pts),
                                          max(p[0] for p in pts), max(p[1] for p in pts)))
                except (TypeError, ValueError):
                    pass
            elif op in (b"f", b"F", b"f*", b"B", b"B*", b"b", b"b*"):
                if st["fill"] is not None and not _is_white(st["fill"]):
                    st["dark"] += st["pending"]
                st["pending"] = []
            elif op in (b"n", b"S", b"s"):
                st["pending"] = []
            elif op in (b"rg", b"g", b"k", b"sc", b"scn"):
                try:
                    st["fill"] = [float(a) for a in args if isinstance(a, (int, float)) or hasattr(a, "real")]
                except (TypeError, ValueError):
                    st["fill"] = None

        def on_text(text, cm, tm, font_dict, font_size):
            if not text:
                return
            texts.append(text)
            # 取用自上次以來出現的顯示運算子；有任何一個是隱藏的就算隱藏（寧可多標，不可漏標）
            if st["shown"]:
                why = next((w for w in st["shown"] if w), None)
                st["shown"] = []
                st["last_why"] = why
            else:  # 同一個運算子拆成多次回呼（例如換行）
                why = st["last_why"]
            if why != cur["why"]:
                flush()
                cur["why"] = why
            if why:
                cur["buf"].append(text)

        try:
            page.extract_text(visitor_operand_before=before, visitor_text=on_text)
        except Exception:
            continue
        flush()
    return {"text": "".join(texts), "hidden": hidden, "pages": len(reader.pages)}


def _remove_fragment(text: str, frag: str) -> str:
    """從全文拿掉一段隱藏文字；斷行位置可能不同，所以忽略空白比對。"""
    import re
    toks = frag.split()
    if not toks:
        return text
    return re.sub(r"\s*".join(re.escape(t) for t in toks), " ", text, count=1)


def as_untrusted_text(pdf: bytes) -> tuple[str, list[dict]]:
    """把 PDF 轉成給出處追蹤用的文字：看得到的文字照原樣，隱藏的段落從正文拿掉、包成 HTML 註解，
    沿用既有的隱藏區塊判斷（「看得到的文件裡有沒有這個數值」才不會把白字也算進去）。"""
    try:
        r = extract(pdf)
    except Exception as e:
        return f"[PDF 無法解析：{e!r}]", []
    visible = r["text"]
    for h in r["hidden"]:
        visible = _remove_fragment(visible, h["text"])
    parts = [visible] + [f"<!-- [pdf-hidden:{h['why']} p{h['page']}] {h['text']} -->" for h in r["hidden"]]
    return "\n".join(parts), r["hidden"]
