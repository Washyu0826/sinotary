"""即時儀表板：模型代理在本機提供 http://127.0.0.1:<埠>/__sinotary/，工作中就能看三位證人的對帳。

- /__sinotary/                    專案清單（只有一個專案時直接進去）
- /__sinotary/dashboard/<專案ID>   儀表板（viewer.html，每 2 秒向下一個網址要最新資料）
- /__sinotary/bundle/<專案ID>.json 最新的 bundle（紀錄檔有變才重算；重算在背景做，期間先回上一版）

即時版不產生零知識證明、不呼叫 LLM（太慢）；正式報告仍用 `sinotary bundle --html`。
只接受 Host 是 127.0.0.1／localhost 的請求，避免網頁透過 DNS rebinding 讀到內容。
"""
from __future__ import annotations

import json
import sys
import threading
import time
from pathlib import Path

from .paths import home_dir

MIN_INTERVAL = 2.0  # 兩次重算之間至少隔幾秒（觀察者每幾秒就會寫一筆，不用每筆都重算）


def projects() -> list[dict]:
    """有登記專案路徑的專案，最近有活動的排前面。"""
    out = []
    base = home_dir() / "projects"
    for d in base.glob("*") if base.exists() else []:
        try:
            meta = json.loads((d / "project.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        p = meta.get("path")
        if not p or not Path(p).exists():
            continue
        mt = 0.0
        for f in ("observer.jsonl", "model.jsonl"):
            try:
                mt = max(mt, (d / f).stat().st_mtime)
            except OSError:
                pass
        out.append({"id": d.name, "path": p, "name": Path(p).name, "active": mt})
    return sorted(out, key=lambda x: -x["active"])


def project_path(pid: str) -> str | None:
    if not (len(pid) == 12 and all(c in "0123456789abcdef" for c in pid)):
        return None
    try:
        p = json.loads((home_dir() / "projects" / pid / "project.json").read_text(encoding="utf-8")).get("path")
    except (OSError, ValueError):
        return None
    return p if p and Path(p).exists() else None


def _sig(pid: str, proj: str) -> tuple:
    from .eco import eco_dir
    st = home_dir() / "projects" / pid
    files = [Path(proj) / ".sinotary" / "agent.jsonl", st / "observer.jsonl", st / "model.jsonl",
             eco_dir(st) / "eco.json"]
    out = []
    for f in files:
        try:
            s = f.stat()
            out.append((s.st_size, s.st_mtime_ns))
        except OSError:
            out.append(None)
    return tuple(out)


def build_bundle(proj: str) -> dict:
    """跟 `sinotary bundle` 同一套對帳，但不產生零知識證明、不呼叫 LLM。"""
    from . import bundle as bundle_mod
    from . import cli, report
    from . import policy as policy_mod
    from . import review as review_mod
    from .paths import project_state_dir
    agent, observer, model, r = cli._recon(proj, None, prove=False, zk=False)
    rep = report.generate(agent, observer, r, use_llm=False, model=model)
    dz = r.get("design") or {}
    if dz.get("diff"):
        cl = dict(dz.get("claim") or {})
        if not cl.get("undisclosed") and cl.get("first_undisclosed"):
            cl["undisclosed"] = cl["first_undisclosed"]
        r["design"]["review"] = review_mod.review(dz["diff"], cl, policy_mod.load(project_state_dir(proj)),
                                                  use_llm=False)
    b = bundle_mod.make_bundle(proj, r, rep, agent, observer, model)
    b["live"] = {"generated_at": int(time.time() * 1000),
                 "note": "即時版：不含零知識證明與 LLM 審查。正式報告請用 sinotary bundle --html。",
                 "eco_state": eco_state(proj)}
    return b


def eco_state(proj: str) -> dict | None:
    """目前這張變更單的即時狀態（給儀表板的變更單卡片）：等待確認／已確認、有沒有待核准的變更申請。"""
    from . import eco as eco_mod
    from .paths import project_state_dir
    try:
        st = eco_mod.load(project_state_dir(proj))
    except Exception:
        return None
    cur = st.get("current")
    if not cur:
        return None
    pend = st.get("pending") or {}
    confirm = [k for k, v in pend.items() if v.get("confirm")]
    requests = [r for v in pend.values() for r in v.get("requests") or []]
    if cur.get("readonly"):
        status = "readonly"
    elif requests:
        status = "awaiting_amendment"
    elif not cur.get("confirmed"):
        status = "awaiting_confirmation" if confirm else "issued"
    else:
        status = "confirmed"
    return {"id": cur.get("id"), "status": status, "confirmed": bool(cur.get("confirmed")),
            "confirmed_ts": cur.get("confirmed_ts"), "issued_ts": cur.get("ts"),
            "confirmed_by": cur.get("confirmed_by"),
            "pending_requests": [{k: r.get(k) for k in ("ref", "kind", "what", "why")} for r in requests][:10],
            "amendments": len(cur.get("amendments") or []),
            "rejected": [{k: r.get(k) for k in ("ref", "kind", "what", "ts")} for r in (cur.get("rejected") or [])][-5:],
            "note": "核准只能在 Claude Code 的確認視窗由人按下；儀表板是唯讀的，AI 用網路請求也無法替自己核准。"}


class LiveBundles:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.cache: dict[str, dict] = {}

    def get(self, pid: str, wait: float = 30.0) -> tuple[bytes | None, dict]:
        proj = project_path(pid)
        if not proj:
            return None, {"error": "unknown_project"}
        sig = _sig(pid, proj)
        with self.lock:
            e = self.cache.setdefault(pid, {"sig": None, "body": None, "building": False, "built_at": 0.0,
                                            "error": None, "done": threading.Event()})
            if (e["sig"] != sig and not e["building"]
                    and (e["body"] is None or time.time() - e["built_at"] >= MIN_INTERVAL)):
                e["building"] = True
                e["done"].clear()
                threading.Thread(target=self._build, args=(pid, proj, sig), daemon=True).start()
            done = e["done"]
        if e["body"] is None:
            done.wait(wait)
        with self.lock:
            return e["body"], {"building": e["building"], "error": e["error"], "built_at": e["built_at"]}

    def _build(self, pid: str, proj: str, sig: tuple) -> None:
        e = self.cache[pid]
        try:
            body = json.dumps(build_bundle(proj), ensure_ascii=False).encode("utf-8")
            with self.lock:
                e.update(sig=sig, body=body, error=None)
        except Exception as ex:  # 對帳失敗：保留上一版，把錯誤顯示在頁面上
            print(f"[live] {pid} 重算失敗：{ex!r}", file=sys.stderr)
            with self.lock:
                e["error"] = repr(ex)[:300]
        finally:
            with self.lock:
                e["building"] = False
                e["built_at"] = time.time()
                e["done"].set()


def index_html(port: int) -> str:
    rows = "".join(
        f'<li><a href="/__sinotary/dashboard/{p["id"]}">{_esc(p["name"])}</a>'
        f'<span>{_esc(p["path"])}</span></li>' for p in projects())
    return ("<!DOCTYPE html><html lang='zh-Hant'><head><meta charset='utf-8'><title>SiNotary 即時儀表板</title>"
            "<style>body{font:15px/1.6 system-ui,'Microsoft JhengHei',sans-serif;max-width:760px;margin:48px auto;"
            "padding:0 20px;color:#14171c}li{margin:10px 0}li span{display:block;color:#5d6573;font-size:13px}"
            "@media(prefers-color-scheme:dark){body{background:#0f1115;color:#e7e9ee}a{color:#7ea2ff}"
            "li span{color:#9aa3b2}}</style></head><body><h1>SiNotary 即時儀表板</h1>"
            + (f"<ul>{rows}</ul>" if rows else "<p>還沒有專案。先在專案資料夾執行 <code>sinotary init</code>。</p>")
            + f"<p style='color:#5d6573;font-size:13px'>模型代理 127.0.0.1:{port}</p></body></html>")


def dashboard_html(pid: str) -> str:
    from importlib import resources
    html = resources.files("sinotary").joinpath("viewer.html").read_text(encoding="utf-8")
    return html.replace("const LIVE_URL = null;", f'const LIVE_URL = "/__sinotary/bundle/{pid}.json";', 1)


def _esc(s: str) -> str:
    return (str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;"))
