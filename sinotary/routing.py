"""機密分流：碰到機密設計檔的模型請求，自動改送公司自己的地端模型（例如 AMD Instinct／Radeon 上的開源模型）。

判斷方式——內容指紋，而不是路徑：
  KiCad 的電路圖、PCB 檔裡，每個元件、每條線、每個接腳都有一個唯一的 UUID。
  `sinotary init` 時把機密檔裡的 UUID 全部收進指紋索引（只存雜湊，不存原文）。
  代理層在轉送前掃描請求內容：同一個請求裡出現 ≥ MIN_HITS 個機密 UUID，就判定這個請求帶著機密內容。
  不管 agent 是用 Read、cat、MCP 工具，還是複製貼上讀到的，都逃不掉。
  第二道：出處。內容被改寫（只 grep 欄位、base64、匯出成別的格式）時 UUID 比不中，
  但讀它的那個工具呼叫，參數裡寫著機密檔的路徑 → 那筆結果一樣算機密（design_tool_reads）。

一旦某段對話碰過機密，整段對話鎖定在地端（對話歷史每次都會重送，之後的請求本來就都帶著機密）。
地端連不上時 fail-closed：寧可讓 agent 停下來，也絕不退回雲端。
"""
from __future__ import annotations

import base64
import fnmatch
import hashlib
import json
import os
import re
import time
import urllib.request
from pathlib import Path

from . import __version__

UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
UUID_BARE_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{32}(?![0-9a-fA-F])")  # 去掉連字號的 UUID
LIST_ONLY_TOOLS = {"Glob", "LS"}  # 只回傳檔名、不回傳內容的工具
DEFAULT_CONFIDENTIAL = ["*.kicad_sch", "*.kicad_pcb", "*.kicad_sym", "*.kicad_mod", "*.net", "*.sch", "*.brd"]
MIN_HITS = 2          # 一個請求裡要比中幾個機密 UUID 才算（UUID 是隨機產生的，比中兩個幾乎不可能是巧合）
MIN_COORD_HITS = 6    # 或比中幾組 PCB 高精度座標（銅箔、走線的位置，每塊板子都不一樣）
COORD_RE = re.compile(r"\(xy (-?\d+\.\d{4,}) (-?\d+\.\d{4,})\)")
SKIP_DIRS = {".git", ".sinotary", ".claude", "node_modules", "__pycache__"}
# 送到地端時保留的欄位；Claude Code 的雲端專屬欄位（thinking、context_management…）地端伺服器多半不認得
KEEP_FIELDS = {"model", "messages", "system", "tools", "tool_choice", "max_tokens", "stream", "temperature",
               "top_p", "top_k", "stop_sequences", "metadata"}
DROP_HEADERS = {"x-api-key", "authorization", "anthropic-beta", "anthropic-dangerous-direct-browser-access"}
ANTHROPIC_NETS = ["160.79.104.0/23"]  # Anthropic 公開的 API 網段；另外執行時也會解析 api.anthropic.com
# 送往地端的請求一律帶這個 User-Agent：AUP（tpe.aupcloud.io）前面的 Cloudflare WAF 會擋 Python 預設的
# "Python-urllib/3.x"（回 403），自訂 UA 實測 200
USER_AGENT = f"SiNotary/{__version__}"


def _h(s: str) -> str:
    return hashlib.sha256(s.lower().encode()).hexdigest()[:20]


# ---------- 指紋索引 ----------

def _iter_confidential(project: Path, patterns: list[str]):
    for root, dirs, files in os.walk(project):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for f in files:
            if any(fnmatch.fnmatch(f, p) for p in patterns):
                yield Path(root) / f


def build_index(project: str | Path, patterns: list[str] | None = None, generic: set[str] | None = None) -> dict:
    """掃描專案裡的機密設計檔，回傳指紋索引（UUID 只存雜湊）。"""
    project = Path(project).resolve()
    patterns = patterns or DEFAULT_CONFIDENTIAL
    fps: dict[str, str] = {}
    coords: dict[str, str] = {}
    files = []
    for p in _iter_confidential(project, patterns):
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rel = p.relative_to(project).as_posix()
        n = 0
        for u in set(UUID_RE.findall(text)):
            if (generic and u.lower() in generic) or u.strip("0-") == "":
                continue
            fps.setdefault(_h(u), rel)
            n += 1
        nc = 0
        for x, y in set(COORD_RE.findall(text)):  # PCB 的高精度座標（銅箔填充、走線）：沒有 UUID 的大段內容靠它
            coords.setdefault(_h(f"{x},{y}"), rel)
            nc += 1
        files.append({"path": rel, "sha256": hashlib.sha256(p.read_bytes()).hexdigest(), "uuids": n, "coords": nc})
    return {"version": 2, "built": time.time(), "patterns": patterns, "min_hits": MIN_HITS,
            "min_coord_hits": MIN_COORD_HITS, "files": files, "fingerprints": fps, "coords": coords}


def save_index(state_dir: Path, idx: dict) -> Path:
    p = Path(state_dir) / "confidential_index.json"
    p.write_text(json.dumps(idx, ensure_ascii=False), encoding="utf-8")
    return p


_IDX_CACHE: dict[str, tuple[float, dict]] = {}


def load_index(state_dir: Path | None) -> dict | None:
    if not state_dir:
        return None
    p = Path(state_dir) / "confidential_index.json"
    try:
        mt = p.stat().st_mtime
    except OSError:
        return None
    c = _IDX_CACHE.get(str(p))
    if c and c[0] == mt:
        return c[1]
    idx = json.loads(p.read_text(encoding="utf-8"))
    _IDX_CACHE[str(p)] = (mt, idx)
    return idx


def _decoded_views(body: bytes) -> list[str]:
    """請求原文＋裡面 base64 文件（例如 Claude Code 讀 PDF、純文字附件）解開後的內容。"""
    text = body.decode("utf-8", errors="ignore")
    views = [text]
    try:
        obj = json.loads(text)
    except ValueError:
        return views

    def walk(o):
        if isinstance(o, dict):
            src = o.get("source")
            if isinstance(src, dict) and src.get("type") == "base64" and isinstance(src.get("data"), str):
                try:
                    raw = base64.b64decode(src["data"])
                    views.append(raw.decode("utf-8", errors="ignore") if b"%PDF" not in raw[:8] else
                                 raw.decode("latin-1", errors="ignore"))
                except Exception:
                    pass
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(obj)
    return views


def _dashed(h: str) -> str:
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"


_TERMS_CACHE: dict[int, re.Pattern | None] = {}


def _design_terms(idx: dict) -> re.Pattern | None:
    """指向機密設計檔的字詞：副檔名、檔名、所在資料夾（相對路徑）。"""
    key = id(idx)
    if key in _TERMS_CACHE:
        return _TERMS_CACHE[key]
    terms = set()
    for pat in idx.get("patterns") or DEFAULT_CONFIDENTIAL:
        ext = pat.lstrip("*")
        if ext.startswith(".") and len(ext) >= 5:   # .kicad_sch、.kicad_pcb…（.sch／.net 太短，只靠檔名）
            terms.add(re.escape(ext))
    for f in idx.get("files") or []:
        rel = f["path"]
        terms.add(re.escape(rel.rsplit("/", 1)[-1]))
        parts = rel.split("/")[:-1]
        for i in range(1, len(parts) + 1):
            terms.add(re.escape("/".join(parts[:i])))
            terms.add(re.escape("\\".join(parts[:i])))
    if not terms:
        _TERMS_CACHE[key] = None
        return None
    rx = re.compile(r"(?<![\w.-])(?:" + "|".join(sorted(terms, key=len, reverse=True)) + r")(?![\w-])", re.I)
    _TERMS_CACHE[key] = rx
    return rx


def _text_of(c) -> str:
    if isinstance(c, str):
        return c
    if isinstance(c, list):
        return "\n".join(_text_of(x) for x in c)
    if isinstance(c, dict):
        return _text_of(c.get("text") or c.get("content") or "")
    return ""


def design_tool_reads(body: bytes, idx: dict | None) -> list[dict]:
    """出處判斷：對話裡哪些工具呼叫碰過機密設計檔。

    內容指紋可以被改寫繞過（只 grep 料表欄位、去掉 UUID 的連字號、base64、kicad-cli 匯出成別的格式）。
    但不管輸出長什麼樣，那個工具呼叫「讀的是誰」寫在呼叫參數裡、或出現在結果的檔名裡。
    所以：工具參數指向機密檔／資料夾，或結果裡出現機密檔名（例如 grep -r 的輸出），它的結果就算機密。
    只回傳檔名的工具（Glob）不算。寧可多鎖：多鎖只是改走地端，少鎖是機密上雲。
    """
    rx = _design_terms(idx or {})
    if rx is None:
        return []
    try:
        msgs = json.loads(body or b"{}").get("messages") or []
    except (ValueError, AttributeError):
        return []
    uses: dict[str, dict] = {}
    results: dict[str, str] = {}
    for m in msgs:
        for b in (m.get("content") if isinstance(m, dict) and isinstance(m.get("content"), list) else []):
            if not isinstance(b, dict):
                continue
            if b.get("type") == "tool_use" and b.get("id"):
                uses[b["id"]] = {"name": b.get("name"), "input": json.dumps(b.get("input") or {}, ensure_ascii=False)}
            elif b.get("type") == "tool_result" and b.get("tool_use_id"):
                results[b["tool_use_id"]] = _text_of(b.get("content"))
    out = []
    for tid, res in results.items():
        u = uses.get(tid)
        if not u or u["name"] in LIST_ONLY_TOOLS:
            continue
        m = rx.search(u["input"].replace("\\\\", "\\"))
        how = "參數指向機密設計檔" if m else None
        if not m:
            m = rx.search(res)
            how = "結果裡出現機密設計檔" if m else None
        if m:
            out.append({"tool_use_id": tid, "tool": u["name"], "term": m.group(0), "how": how})
    return out


def scan(body: bytes, idx: dict | None) -> dict:
    """回傳 {'hits': 比中的 UUID 數, 'files': 來自哪些機密檔, 'confidential': bool}。"""
    if not idx or not idx.get("fingerprints"):
        return {"hits": 0, "files": [], "confidential": False}
    fps, cfp = idx["fingerprints"], idx.get("coords") or {}
    seen: dict[str, str] = {}
    cseen: dict[str, str] = {}
    for v in _decoded_views(body):
        for u in UUID_RE.findall(v) + [_dashed(x) for x in UUID_BARE_RE.findall(v)]:
            h = _h(u)
            if h in fps:
                seen[h] = fps[h]
        if cfp and "(xy " in v:
            for x, y in COORD_RE.findall(v):
                h = _h(f"{x},{y}")
                if h in cfp:
                    cseen[h] = cfp[h]
    files = sorted(set(seen.values()) | set(cseen.values()))
    conf = len(seen) >= idx.get("min_hits", MIN_HITS) or len(cseen) >= idx.get("min_coord_hits", MIN_COORD_HITS)
    reads = design_tool_reads(body, idx)
    return {"hits": len(seen), "coord_hits": len(cseen), "files": files, "tool_reads": reads[:10],
            "confidential": conf or bool(reads), "by": "fingerprint" if conf else "tool_read" if reads else None}


# ---------- 對話鎖定 ----------

def session_key(body: bytes) -> str:
    """Claude Code 會在 metadata.user_id 帶 session id；沒有就用整個專案當一段對話。"""
    try:
        uid = (json.loads(body or b"{}").get("metadata") or {}).get("user_id") or ""
    except ValueError:
        uid = ""
    m = re.search(r"session_([0-9a-fA-F-]{8,})", uid)
    return m.group(1) if m else ("u_" + hashlib.sha256(uid.encode()).hexdigest()[:12] if uid else "project")


def locks_path(state_dir: Path) -> Path:
    return Path(state_dir) / "route_locks.json"


def read_locks(state_dir: Path) -> dict:
    try:
        return json.loads(locks_path(state_dir).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def lock(state_dir: Path, key: str, info: dict) -> None:
    locks = read_locks(state_dir)
    if key not in locks:
        locks[key] = {"since": time.time(), **info}
        tmp = locks_path(state_dir).with_suffix(".tmp")
        tmp.write_text(json.dumps(locks, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, locks_path(state_dir))


# ---------- 地端端點 ----------

def onprem_config(pol: dict | None = None) -> dict:
    """環境變數優先，其次是政策檔的 onprem 區塊。"""
    cfg = dict((pol or {}).get("onprem") or {})
    if os.environ.get("SINOTARY_ONPREM_URL"):
        cfg["url"] = os.environ["SINOTARY_ONPREM_URL"]
    if os.environ.get("SINOTARY_ONPREM_TOKEN"):
        cfg["token"] = os.environ["SINOTARY_ONPREM_TOKEN"]
    if os.environ.get("SINOTARY_ONPREM_MODEL"):
        cfg["model"] = os.environ["SINOTARY_ONPREM_MODEL"]
    if os.environ.get("SINOTARY_ONPREM_PUBKEY"):
        cfg["pubkey"] = os.environ["SINOTARY_ONPREM_PUBKEY"]
    if cfg.get("pubkey"):
        # 從終端機複製時常帶到空白、換行或引號；公鑰是 base64，去掉這些不會改變金鑰
        cfg["pubkey"] = cfg["pubkey"].strip().strip("\"'").strip()
    cfg.setdefault("label", "公司地端模型")
    return cfg


def onprem_url(pol: dict | None = None) -> str | None:
    u = onprem_config(pol).get("url")
    return u.rstrip("/") if u else None


def onprem_headers(orig: dict, cfg: dict) -> dict:
    """去掉 Anthropic 金鑰（絕不能送到別的地方），換成地端的認證。"""
    h = {k: v for k, v in orig.items() if k.lower() not in DROP_HEADERS and k.lower() != "user-agent"}
    h["User-Agent"] = USER_AGENT
    tok = cfg.get("token")
    if tok:
        # JupyterHub（AUP Learning Cloud）的埠轉發用 "token" 認證；一般伺服器用 Bearer
        h["Authorization"] = tok if " " in tok else f"token {tok}"
    h["x-api-key"] = "sinotary-onprem"
    return h


def onprem_body(body: bytes, cfg: dict) -> tuple[bytes, dict]:
    obj = json.loads(body or b"{}")
    orig_model = obj.get("model")
    out = {k: v for k, v in obj.items() if k in KEEP_FIELDS}
    if cfg.get("model"):
        out["model"] = cfg["model"]
    if isinstance(out.get("max_tokens"), int):
        out["max_tokens"] = min(out["max_tokens"], int(cfg.get("max_tokens", 8192)))
    return json.dumps(out, ensure_ascii=False).encode("utf-8"), {"model_from": orig_model, "model_to": out.get("model")}


def probe(url: str, token: str | None = None, timeout: float = 10) -> dict:
    """GET /sinotary/attest（我們的地端閘道）或 /v1/models，確認端點活著。"""
    token = token or os.environ.get("SINOTARY_ONPREM_TOKEN")
    for path in ("/sinotary/attest", "/v1/models", "/api/v1/models"):
        req = urllib.request.Request(url.rstrip("/") + path, headers={"User-Agent": USER_AGENT})
        if token:
            req.add_header("Authorization", token if " " in token else f"token {token}")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                data = json.loads(r.read() or b"{}")
            if path == "/sinotary/attest":
                hw = data.get("claims", {})
                return {"ok": True, "summary": f"{hw.get('gpu', '?')} · {hw.get('model', '?')}", "attest": data}
            names = [m.get("id") for m in data.get("data", [])][:3]
            return {"ok": True, "summary": "模型：" + ", ".join(map(str, names))}
        except Exception as e:
            err = repr(e)[:200]
    return {"ok": False, "error": err}


# ---------- 地端硬體自述的驗證 ----------

def parse_attestation(headers) -> dict | None:
    """地端閘道在回應標頭放 x-sinotary-attest（base64 JSON）與 x-sinotary-attest-sig。"""
    raw = headers.get("x-sinotary-attest")
    if not raw:
        return None
    try:
        claims = json.loads(base64.b64decode(raw))
    except Exception:
        return {"valid": False, "error": "無法解析"}
    return {"claims": claims, "claims_b64": raw, "sig": headers.get("x-sinotary-attest-sig"),
            "alg": headers.get("x-sinotary-attest-alg"), "pub": headers.get("x-sinotary-attest-pub")}


def verify_attestation(att: dict, pinned_pub: str | None, body_sha: str | None = None) -> dict:
    from .signer import verify, fingerprint
    if not att or "claims_b64" not in att:
        return {"valid": False, "reason": "沒有硬體自述"}
    pub = pinned_pub or att.get("pub")
    ok = bool(att.get("sig") and att.get("alg") and pub and verify(att["alg"], pub, att["claims_b64"], att["sig"]))
    res = {"valid": ok, "pinned": bool(pinned_pub), "key": fingerprint(pub) if pub else None}
    if pinned_pub and att.get("pub") and att["pub"] != pinned_pub:
        res.update(valid=False, reason=f"簽章金鑰不是釘選的那一把（閘道 {fingerprint(att['pub'])}，"
                                       f"釘選 {fingerprint(pinned_pub)}）", gateway_key=fingerprint(att["pub"]))
    if ok and body_sha and att["claims"].get("request_sha256") not in (None, body_sha):
        res.update(valid=False, reason="自述綁定的請求雜湊對不上")
    return res
