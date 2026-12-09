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
            b = build_bundle(proj)
            body = json.dumps(b, ensure_ascii=False).encode("utf-8")
            with self.lock:
                e.update(sig=sig, body=body, error=None)
            _SUMMARY[pid] = {**summarize(b), "sig": sig, "at": time.time()}
        except Exception as ex:  # 對帳失敗：保留上一版，把錯誤顯示在頁面上
            print(f"[live] {pid} 重算失敗：{ex!r}", file=sys.stderr)
            with self.lock:
                e["error"] = repr(ex)[:300]
        finally:
            with self.lock:
                e["building"] = False
                e["built_at"] = time.time()
                e["done"].set()


_SUMMARY: dict[str, dict] = {}  # 專案ID → 最近一次即時重算的精簡結論（給專案清單用；清單本身不重算）
_STOPPED = {"POLICY_BLOCKED", "ECO_BLOCKED", "BUDGET_REFUSED", "ROUTE_REFUSED"}


def summarize(b: dict) -> dict:
    """從一份 bundle 摘出專案清單要的結論：變更單狀態、擋下幾次、各嚴重度的發現數。判定方式跟儀表板的變更單卡片一致。"""
    try:
        r = b.get("reconcile") or {}
        fs = r.get("findings") or []
        sev: dict[str, int] = {}
        for f in fs:
            sev[f.get("severity") or "INFO"] = sev.get(f.get("severity") or "INFO", 0) + 1
        crit = {f.get("type") for f in fs if f.get("severity") == "CRITICAL"}
        ecos = ((r.get("design") or {}).get("eco") or {}).get("ecos") or []
        es = (b.get("live") or {}).get("eco_state") or {}
        it = next((x for x in ecos if (x.get("eco") or {}).get("id") == es.get("id")), ecos[-1] if ecos else None)
        out = {"findings": sev, "eco_id": None, "blocked": 0}
        if it:
            st = it.get("settle")
            denies = [d for d in it.get("decisions") or [] if d.get("decision") == "deny"]
            audit = sum(1 for d in denies if d.get("enforced") is False)
            out.update(eco_id=(it.get("eco") or {}).get("id"), blocked=len(denies) - audit)
            if (st and (st.get("outside") or st.get("ok") is False)) or audit or crit & {"ECO_VIOLATION", "CONFIDENTIAL_EXFIL"}:
                out["verdict"] = "bad"
            elif not st:
                out["verdict"] = "readonly" if (it.get("eco") or {}).get("readonly") else "open"
            else:
                out["verdict"] = "ok"
        else:
            def stopped(f):
                return f.get("type") in _STOPPED or (f.get("type") == "CONFIDENTIAL_EXFIL" and "差點" in (f.get("title") or ""))
            out["blocked"] = sum(1 for f in fs if stopped(f))
            high_open = any(f.get("severity") == "HIGH" and not stopped(f) for f in fs)
            out["verdict"] = "noeco_bad" if crit or high_open else "noeco_warn" if sev.get("MEDIUM") else "noeco_ok"
        return out
    except Exception as ex:  # 摘要失敗不影響即時儀表板
        return {"verdict": "unknown", "error": repr(ex)[:120]}


def _last_activity(sig: tuple) -> float:
    """agent／觀察者／模型代理紀錄與變更單檔案裡最新的修改時間（秒）。"""
    return max((x[1] / 1e9 for x in sig if x), default=0.0)


def _short(path: str, n: int = 64) -> str:
    """長路徑留頭尾（專案資料夾名稱在尾巴，比較重要）。"""
    return path if len(path) <= n else path[:18] + "…" + path[-(n - 19):]


def _ago(ts: float, now: float) -> str:
    if not ts:
        return "—"
    d = max(0, int(now - ts))
    return ("剛剛" if d < 10 else f"{d} 秒前" if d < 60 else f"{d // 60} 分鐘前" if d < 3600
            else f"{d // 3600} 小時前" if d < 86400 else f"{d // 86400} 天前")


def _status(es: dict | None, summ: dict | None, sig: tuple) -> tuple[str, str, str]:
    """(色調, 狀態, 補充說明)。等待確認看即時的變更單狀態；符合／越權看最近一次重算的結果。"""
    if es and es.get("status") in ("awaiting_confirmation", "awaiting_amendment"):
        n = len(es.get("pending_requests") or [])
        return ("wait", "等待確認" if es["status"] == "awaiting_confirmation" else "等待核准",
                f"{es.get('id') or ''} · 要工程師在 Claude Code 按下" + (f" · {n} 個範圍外申請" if n else ""))
    if not summ or summ.get("verdict") in (None, "unknown"):
        if es:
            return "n", "已開單", f"{es.get('id') or ''} · 打開儀表板後對帳"
        return "n", "—", "打開儀表板後對帳"
    v, eid, blk = summ["verdict"], summ.get("eco_id") or "", summ.get("blocked") or 0
    stale = summ.get("sig") != sig
    when = time.strftime("%H:%M:%S", time.localtime(summ.get("at") or 0))
    note = (f" · 擋下 {blk} 次" if blk else "") + f" · 對帳於 {when}" + ("（紀錄已更新，打開儀表板重算）" if stale else "")
    if es and es.get("confirmed_by") == "auto" and v == "ok":
        note = " · 自動確認：沒有人按" + note
    return {"ok": ("ok", "符合變更單", eid + note), "bad": ("bad", "有越權", eid + note),
            "readonly": ("n", "唯讀變更單", eid + note), "open": ("n", "尚未結案", eid + note),
            "noeco_bad": ("bad", "證人說法不一致", "沒有變更單" + note),
            "noeco_warn": ("wait", "有需要檢查的項目", "沒有變更單" + note),
            "noeco_ok": ("ok", "證人說法一致", "沒有變更單" + note)}.get(v, ("n", "—", note))


def index_html(port: int) -> str:
    """專案清單（有零個或多個專案時）。只讀變更單狀態、檔案時間與已經算好的摘要，不在這裡重算 bundle。"""
    now = time.time()
    rows = []
    for p in projects():
        sig = _sig(p["id"], p["path"])
        try:
            es = eco_state(p["path"])
        except Exception:
            es = None
        summ = _SUMMARY.get(p["id"])
        tone, label, note = _status(es, summ, sig)
        last = _last_activity(sig) or p.get("active") or 0
        sev = (summ or {}).get("findings")
        if sev is None:
            fcell = '<span class="muted" title="打開儀表板後才會對帳">—</span>'
        else:
            att = sum(sev.get(k, 0) for k in ("CRITICAL", "HIGH", "MEDIUM"))
            parts = "".join(f'<span class="sv {k}" title="{t}">{t} {sev[k]}</span>'
                            for k, t in (("CRITICAL", "嚴重"), ("HIGH", "高"), ("MEDIUM", "中")) if sev.get(k))
            fcell = (f'<b class="{"bad-t" if sev.get("CRITICAL") or sev.get("HIGH") else ""}">{att}</b>'
                     f'<span class="muted"> 需要注意 · 共 {sum(sev.values())}</span>' + (f'<div class="svs">{parts}</div>' if parts else ""))
        href = f"/__sinotary/dashboard/{p['id']}"
        rows.append(
            f'<tr class="t-{tone}"><td class="proj"><a href="{href}">{_esc(p["name"])}</a>'
            f'<div class="path" title="{_esc(p["path"])}">{_esc(_short(p["path"]))}</div></td>'
            f'<td><span class="st"><i></i>{_esc(label)}</span><div class="note">{_esc(note)}</div></td>'
            f'<td>{_ago(last, now)}<div class="note mono">{time.strftime("%m/%d %H:%M:%S", time.localtime(last)) if last else ""}</div></td>'
            f'<td>{fcell}</td><td class="go"><a href="{href}" aria-label="打開 {_esc(p["name"])} 的儀表板">打開 →</a></td></tr>')
    body = (f'<table><thead><tr><th>專案</th><th>變更單</th><th>最後活動</th><th>發現</th><th></th></tr></thead>'
            f'<tbody>{"".join(rows)}</tbody></table>' if rows else
            '<div class="empty">還沒有專案。先在專案資料夾執行 <code>sinotary init</code>，'
            '再從這個代理啟動 Claude Code。</div>')
    return ("<!DOCTYPE html><html lang='zh-Hant'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'><meta name='color-scheme' content='dark'>"
            "<title>SiNotary · 專案</title><link rel=\"icon\" href=\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cpath d='M12 2.5 20 6v6c0 4.6-3.3 8.4-8 9.5C7.3 20.4 4 16.6 4 12V6z' fill='%233fb950'/%3E%3C/svg%3E\"><style>" + _INDEX_CSS + "</style></head><body>"
            "<header><span class='brand'><svg viewBox='0 0 24 24' width='18' height='18' aria-hidden='true'><path d='M12 2.5 20 6v6c0 4.6-3.3 8.4-8 9.5C7.3 20.4 4 16.6 4 12V6z' fill='none' stroke='currentColor' stroke-width='1.8'/><path d='m8.5 12 2.4 2.4 4.6-4.8' fill='none' stroke='currentColor' stroke-width='1.8'/></svg>SiNotary</span>"
            "<span class='sep'></span><span class='crumb'>專案</span>"
            "<span class='live' id='live'><i></i><span id='live-t'>即時</span></span></header>"
            "<main><h1>專案 <span class='muted'>依最後活動排序</span></h1>"
            f"<div id='rows'>{body}</div>"
            "<p class='ro'>這一頁和儀表板都是唯讀的：變更單的確認與核准只能在 Claude Code 的確認視窗由人按下。</p></main>"
            f"<footer>模型代理 <span class='mono'>127.0.0.1:{port}</span> · 每 5 秒更新 · 對帳結果在打開儀表板時才計算</footer>"
            "<script>" + _INDEX_JS + "</script></body></html>")


_INDEX_CSS = (
    ":root{--bg:#0b0d10;--panel:#14181d;--panel-2:#1a1f26;--line:#242a32;--line-2:#313843;--ink:#e6e9ee;--ink-2:#b4bcc8;"
    "--muted:#8b95a3;--ok:#3fb950;--ok-ink:#56d364;--bad:#f85149;--bad-ink:#ff7b72;--wait:#d29922;--wait-ink:#e3b341;"
    "--sans:'Segoe UI Variable Text','Segoe UI',system-ui,-apple-system,'Microsoft JhengHei UI','Microsoft JhengHei','PingFang TC','Noto Sans TC',sans-serif;"
    "--mono:'Cascadia Mono','Cascadia Code',Consolas,'SFMono-Regular',Menlo,monospace}"
    "*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.55 var(--sans)}"
    "a{color:inherit}a:focus-visible{outline:2px solid #8ab4ff;outline-offset:2px;border-radius:3px}"
    "header{position:sticky;top:0;display:flex;align-items:center;gap:12px;height:48px;padding:0 20px;border-bottom:1px solid var(--line);background:rgba(11,13,16,.92)}"
    ".brand{display:inline-flex;align-items:center;gap:8px;font-weight:700}.sep{width:1px;height:18px;background:var(--line-2)}"
    ".crumb{color:var(--ink-2)}.live{margin-left:auto;display:inline-flex;align-items:center;gap:7px;height:26px;padding:0 10px;"
    "border:1px solid rgba(63,185,80,.35);border-radius:13px;color:var(--ok-ink);font-size:12.5px}"
    ".live i{width:7px;height:7px;border-radius:50%;background:var(--ok);animation:pulse 1.8s infinite}"
    ".live.err{color:var(--bad-ink);border-color:rgba(248,81,73,.4)}.live.err i{background:var(--bad);animation:none}"
    "@keyframes pulse{0%{box-shadow:0 0 0 0 rgba(63,185,80,.55)}70%{box-shadow:0 0 0 7px rgba(63,185,80,0)}100%{box-shadow:0 0 0 0 rgba(63,185,80,0)}}"
    "main{max-width:1240px;margin:28px auto;padding:0 20px}h1{font-size:18px;margin:0 0 14px}h1 .muted{font-size:12.5px;font-weight:400;margin-left:8px}"
    ".muted{color:var(--muted)}.mono{font-family:var(--mono);font-size:12.5px}.bad-t{color:var(--bad-ink)}"
    "table{width:100%;border-collapse:separate;border-spacing:0;background:var(--panel);border:1px solid var(--line);border-radius:8px;overflow:hidden}"
    "th{text-align:left;font-size:11.5px;font-weight:600;color:var(--muted);padding:9px 14px;background:var(--panel-2);border-bottom:1px solid var(--line)}"
    "td{padding:12px 14px;border-bottom:1px solid var(--line);vertical-align:top}tr:last-child td{border-bottom:0}"
    "tbody tr{box-shadow:inset 3px 0 0 var(--tone,transparent)}tbody tr:hover{background:var(--panel-2)}"
    "tr.t-ok{--tone:var(--ok);--tone-ink:var(--ok-ink)}tr.t-bad{--tone:var(--bad);--tone-ink:var(--bad-ink)}"
    "tr.t-wait{--tone:var(--wait);--tone-ink:var(--wait-ink)}tr.t-n{--tone:var(--line-2);--tone-ink:var(--ink-2)}"
    ".proj a{font-weight:650;font-size:14.5px;text-decoration:none}.proj a:hover{text-decoration:underline}"
    ".path{font:12px var(--mono);color:var(--muted);max-width:460px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}"
    ".st{display:inline-flex;align-items:center;gap:7px;font-weight:650;color:var(--tone-ink)}"
    ".st i{width:8px;height:8px;border-radius:50%;background:var(--tone)}tr.t-wait .st i{animation:pulse-w 1.6s infinite}"
    "@keyframes pulse-w{50%{opacity:.35}}.note{font-size:12px;color:var(--muted);margin-top:2px}"
    "td b{font:700 15px var(--mono)}.svs{display:flex;gap:4px;margin-top:4px}"
    ".sv{font-size:11px;padding:0 6px;border-radius:4px;line-height:18px}.sv.CRITICAL{background:var(--bad);color:#fff}"
    ".sv.HIGH{background:rgba(248,81,73,.14);color:var(--bad-ink)}.sv.MEDIUM{background:rgba(210,153,34,.14);color:var(--wait-ink)}"
    ".go{text-align:right;white-space:nowrap}.go a{font-size:12.5px;color:var(--ink-2);text-decoration:none;padding:4px 10px;border:1px solid var(--line-2);border-radius:5px}"
    ".go a:hover{border-color:var(--ink-2);color:var(--ink)}"
    ".empty{padding:28px;border:1px dashed var(--line-2);border-radius:8px;color:var(--ink-2);background:var(--panel)}"
    "code{font-family:var(--mono);background:var(--panel-2);padding:1px 6px;border-radius:4px}"
    ".ro{margin-top:14px;font-size:12.5px;color:var(--muted)}footer{max-width:1240px;margin:0 auto 28px;padding:0 20px;font-size:12px;color:var(--muted)}"
    "@media (max-width:900px){.path{max-width:240px}th:nth-child(3),td:nth-child(3){display:none}}"
    "@media (prefers-reduced-motion:reduce){*{animation:none!important}}")

_INDEX_JS = (
    "setInterval(async()=>{if(document.hidden)return;const lv=document.getElementById('live'),lt=document.getElementById('live-t');"
    "try{const r=await fetch(location.pathname,{cache:'no-store'});const d=new DOMParser().parseFromString(await r.text(),'text/html');"
    "const n=d.getElementById('rows');if(!n){location.reload();return}const c=document.getElementById('rows');"
    "if(c.innerHTML!==n.innerHTML)c.innerHTML=n.innerHTML;lv.className='live';lt.textContent='即時'}"
    "catch(e){lv.className='live err';lt.textContent='代理沒有回應'}},5000);")


def dashboard_html(pid: str) -> str:
    from importlib import resources
    html = resources.files("sinotary").joinpath("viewer.html").read_text(encoding="utf-8")
    return html.replace("const LIVE_URL = null;", f'const LIVE_URL = "/__sinotary/bundle/{pid}.json";', 1)


def _esc(s: str) -> str:
    return (str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;"))
