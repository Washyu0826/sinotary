"""Token 計量與預算：所有模型請求都經過 SiNotary 代理，所以用量可以在這裡算清楚、設上限。

  - 每個回應的 usage（input／output／cache）記到「每人每天」的帳本：<SiNotary 資料夾>/usage/<日期>.json
  - 雲端與地端分開記；地端的用量另外估「如果送雲端要花多少」= 省下的費用（估算）
  - 預算以 token 設定（每人每天的雲端 token 上限），儀表板同時換算成台幣
  - 用到 80%：下一次下指令時警告；用到 100%：之後的請求自動改走地端模型；
    地端不可用就停止並說明原因（fail-closed，不偷偷超支）

「每人」= 跑代理的作業系統帳號（可用環境變數 SINOTARY_USER 或 policy.json 的 "user" 覆寫）。

設定（觀察者資料夾的 policy.json）：
  "token_budget": {"per_user_per_day": 2000000, "warn_at": 0.8, "on_exceed": "onprem"}   # 沒設就只計量、不設限
  "token_prices": {"usd_per_mtok": {"input": 3, "output": 15, "cache_read": 0.3, "cache_write": 3.75}, "usd_twd": 32}

邊界：
  - 單價是設定檔裡的數字，預設值只是示意，請依實際合約或官方價目修改；換算出來的金額是估算，不是帳單。
  - 預算在「請求送出前」檢查累計用量，所以最後一個請求可能略微超過上限。
  - 帳本是本機檔案，用來控管成本，不是防竄改的證據；每個回應的 usage 另外都寫在簽章的模型紀錄裡。
"""
from __future__ import annotations

import getpass
import json
import os
import threading
import time
from pathlib import Path

from .paths import home_dir

DEFAULT_PRICES = {"usd_per_mtok": {"input": 3.0, "output": 15.0, "cache_read": 0.3, "cache_write": 3.75},
                  "usd_twd": 32.0}
FIELDS = {"input": "input_tokens", "output": "output_tokens", "cache_read": "cache_read_input_tokens",
          "cache_write": "cache_creation_input_tokens"}
_lock = threading.Lock()


def user(pol: dict | None = None) -> str:
    u = os.environ.get("SINOTARY_USER") or (pol or {}).get("user")
    if u:
        return str(u)
    try:
        return getpass.getuser()
    except Exception:
        return "unknown"


def prices(pol: dict | None = None) -> dict:
    p = json.loads(json.dumps(DEFAULT_PRICES))
    cfg = (pol or {}).get("token_prices") or {}
    p["usd_per_mtok"].update(cfg.get("usd_per_mtok") or {})
    if cfg.get("usd_twd"):
        p["usd_twd"] = float(cfg["usd_twd"])
    return p


def split(usage: dict | None) -> dict:
    u = usage or {}
    return {k: int(u.get(f) or 0) for k, f in FIELDS.items()}


def total(parts: dict) -> int:
    return sum(int(parts.get(k) or 0) for k in FIELDS)


def cost_twd(parts: dict, pr: dict) -> float:
    usd = sum(int(parts.get(k) or 0) * float(pr["usd_per_mtok"].get(k, 0)) for k in FIELDS) / 1e6
    return round(usd * float(pr["usd_twd"]), 2)


def _ledger_path(day: str | None = None) -> Path:
    d = home_dir() / "usage"
    d.mkdir(parents=True, exist_ok=True)
    return d / f"{day or time.strftime('%Y-%m-%d')}.json"


def _read(day: str | None = None) -> dict:
    try:
        return json.loads(_ledger_path(day).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def record(who: str, target: str, usage: dict | None) -> None:
    """target：cloud 或 onprem。"""
    parts = split(usage)
    if not total(parts):
        return
    try:
        with _lock:
            led = _read()
            row = led.setdefault(who, {}).setdefault(target, {**{k: 0 for k in FIELDS}, "requests": 0})
            for k in FIELDS:
                row[k] = int(row.get(k, 0)) + parts[k]
            row["requests"] = int(row.get("requests", 0)) + 1
            p = _ledger_path()
            tmp = p.with_suffix(f".{os.getpid()}.tmp")
            tmp.write_text(json.dumps(led, ensure_ascii=False, indent=1), encoding="utf-8")
            tmp.replace(p)
    except OSError:
        pass  # 帳本寫不進去不該中斷模型回應；簽章的模型紀錄裡仍有每個回應的 usage


def status(pol: dict | None = None, who: str | None = None) -> dict:
    """今天這個人的用量與預算狀態。"""
    who = who or user(pol)
    led = _read().get(who, {})
    cloud, onprem = led.get("cloud", {}), led.get("onprem", {})
    pr = prices(pol)
    cfg = (pol or {}).get("token_budget") or {}
    limit = int(cfg.get("per_user_per_day") or 0)
    used = total(cloud)
    frac = (used / limit) if limit else 0.0
    warn_at = float(cfg.get("warn_at", 0.8))
    return {"user": who, "day": time.strftime("%Y-%m-%d"), "limit": limit, "used": used,
            "fraction": round(frac, 4), "warn_at": warn_at,
            "state": "none" if not limit else "exceeded" if frac >= 1 else "warn" if frac >= warn_at else "ok",
            "on_exceed": cfg.get("on_exceed", "onprem"),
            "cloud": {**split({FIELDS[k]: cloud.get(k, 0) for k in FIELDS}), "requests": cloud.get("requests", 0),
                      "tokens": used, "twd": cost_twd(cloud, pr)},
            "onprem": {**split({FIELDS[k]: onprem.get(k, 0) for k in FIELDS}), "requests": onprem.get("requests", 0),
                       "tokens": total(onprem), "saved_twd": cost_twd(onprem, pr)},
            "prices": pr}


def message(st: dict) -> str | None:
    if st["state"] == "warn":
        return (f"⚠ SiNotary：{st['user']} 今天的雲端 token 用量已達 {st['fraction']:.0%}"
                f"（{st['used']:,}／{st['limit']:,}，約 NT${st['cloud']['twd']:,.0f}）。用完後會自動改走地端模型。")
    if st["state"] == "exceeded":
        return (f"⛔ SiNotary：{st['user']} 今天的雲端 token 預算已用完（{st['used']:,}／{st['limit']:,}）。"
                + ("之後的請求改走地端模型。" if st["on_exceed"] == "onprem" else "之後的請求會被拒絕。"))
    return None


def summarize(model: list[dict], pol: dict | None = None) -> dict:
    """從簽章的模型紀錄算出這次任務的用量（給證據包與儀表板）。"""
    pr = prices(pol)
    agg = {"cloud": {k: 0 for k in FIELDS}, "onprem": {k: 0 for k in FIELDS}}
    n = {"cloud": 0, "onprem": 0}
    for r in model:
        if r.get("kind") != "model_response":
            continue
        d = r.get("data") or {}
        tgt = "onprem" if d.get("target") == "onprem" else "cloud"
        parts = split(d.get("usage"))
        if not total(parts):
            continue
        n[tgt] += 1
        for k in FIELDS:
            agg[tgt][k] += parts[k]
    routed = [r for r in model if r.get("kind") == "model_routed" and (r.get("data") or {}).get("reason") == "budget"]
    refused = [r for r in model if r.get("kind") == "model_budget_refused"]
    return {"cloud": {**agg["cloud"], "tokens": total(agg["cloud"]), "requests": n["cloud"],
                      "twd": cost_twd(agg["cloud"], pr)},
            "onprem": {**agg["onprem"], "tokens": total(agg["onprem"]), "requests": n["onprem"],
                       "saved_twd": cost_twd(agg["onprem"], pr)},
            "budget_routed": len(routed), "budget_refused": len(refused), "prices": pr,
            "note": "金額依設定檔單價估算，不是帳單"}
