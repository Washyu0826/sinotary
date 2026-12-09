"""路徑與正規化工具（Windows / POSIX 共用）。"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path


def service_home() -> Path | None:
    """Windows 服務模式安裝過的話，第二、第三證人的資料在 %ProgramData%\\SiNotary（一般使用者唯讀）。"""
    if os.name != "nt":
        return None
    d = Path(os.environ.get("ProgramData", r"C:\\ProgramData")) / "SiNotary"
    return d if (d / "service.json").exists() else None


def home_dir() -> Path:
    """SiNotary 的資料夾（觀察者紀錄、模型代理紀錄、金鑰）。

    優先順序：SINOTARY_HOME 環境變數 → 服務模式的 %ProgramData%\\SiNotary → ~/.sinotary
    """
    p = os.environ.get("SINOTARY_HOME")
    base = Path(p) if p else (service_home() or Path.home() / ".sinotary")
    try:
        base.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass  # 服務模式下一般使用者沒有寫入權限，讀取仍然可以
    return base


def norm_path(p: str | os.PathLike) -> str:
    """把路徑正規化成可比較的形式：絕對路徑、正斜線、Windows 下不分大小寫。"""
    s = os.path.abspath(os.fspath(p))
    s = os.path.normcase(s)  # Windows: 轉小寫、反斜線
    return s.replace("\\", "/")


def project_id(project_dir: str | os.PathLike) -> str:
    return hashlib.sha256(norm_path(project_dir).encode("utf-8")).hexdigest()[:12]


def project_state_dir(project_dir: str | os.PathLike) -> Path:
    """觀察者為某個專案保存資料的位置（在專案資料夾之外）。"""
    d = home_dir() / "projects" / project_id(project_dir)
    try:
        d.mkdir(parents=True, exist_ok=True)
        meta = d / "project.json"
        if not meta.exists():  # 即時儀表板用：從專案 ID 找回專案資料夾
            meta.write_text(json.dumps({"path": os.path.abspath(os.fspath(project_dir))}, ensure_ascii=False),
                            encoding="utf-8")
    except OSError:
        pass
    return d


def agent_log_path(project_dir: str | os.PathLike) -> Path:
    """agent 自述紀錄（hook 寫入），放在專案內 .sinotary/。"""
    d = Path(project_dir) / ".sinotary"
    d.mkdir(parents=True, exist_ok=True)
    return d / "agent.jsonl"


def observer_log_path(project_dir: str | os.PathLike) -> Path:
    return project_state_dir(project_dir) / "observer.jsonl"


def heartbeat_path(project_dir: str | os.PathLike) -> Path:
    return project_state_dir(project_dir) / "heartbeat"


def rel_to(path: str, project_dir: str) -> str:
    """回傳相對於專案的顯示路徑；不在專案內就回傳原路徑。"""
    np, nd = norm_path(path), norm_path(project_dir)
    if np == nd:
        return "."
    if np.startswith(nd + "/"):
        return np[len(nd) + 1:]
    return np


def model_log_path(project_dir: str | os.PathLike) -> Path:
    """第三證人：模型 API 攔截代理的紀錄（在專案資料夾之外，agent 碰不到）。"""
    return project_state_dir(project_dir) / "model.jsonl"


def model_stream_dir(project_dir: str | os.PathLike) -> Path:
    d = project_state_dir(project_dir) / "model_streams"
    d.mkdir(parents=True, exist_ok=True)
    return d
