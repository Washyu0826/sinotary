"""服務模式（Windows）：觀察者與模型代理以 SYSTEM 身分在背景執行。

為什麼：如果觀察者、代理和 agent 用同一個帳號跑，agent 理論上可以去改觀察者的紀錄。
服務模式把第二、第三證人的紀錄放在 %ProgramData%\\SiNotary，ACL 設成
「SYSTEM／Administrators 可寫、一般使用者只能讀」——agent 讀得到（方便自己驗證），改不了。

做法：用工作排程器建立「開機時以 SYSTEM 執行」的工作（不需要額外套件），
每個工作執行 %ProgramData%\\SiNotary\\bin 底下的 .cmd 啟動檔（避開 schtasks /TR 的 261 字元限制）。

⚠ SYSTEM 會執行這裡記錄的 Python 與 sinotary 程式碼。如果它們裝在使用者可寫的位置
（例如 %LOCALAPPDATA%），agent 就能改程式碼來提權或破壞觀察者。正式部署請裝在 Program Files，
或用打包好的執行檔。install 會檢查並警告。
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from .paths import project_id

TASK_FOLDER = "SiNotary"


def programdata_home() -> Path:
    return Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "SiNotary"


def _run(cmd: list[str], dry: bool) -> int:
    print("  > " + subprocess.list2cmdline(cmd))
    if dry:
        return 0
    return subprocess.run(cmd, check=False).returncode


def _user_writable(path: str) -> bool:
    p = os.path.normcase(os.path.abspath(path))
    roots = [os.environ.get(k, "") for k in ("USERPROFILE", "LOCALAPPDATA", "APPDATA")]
    return any(r and p.startswith(os.path.normcase(r)) for r in roots)


def _launcher(home: Path, name: str, args: list[str]) -> Path:
    bindir = home / "bin"
    bindir.mkdir(parents=True, exist_ok=True)
    base = [sys.executable] if getattr(sys, "frozen", False) else [sys.executable, "-m", "sinotary.cli"]
    line = subprocess.list2cmdline([*base, *args])
    f = bindir / f"{name}.cmd"
    f.write_text("@echo off\r\n"
                 f"set SINOTARY_HOME={home}\r\n"
                 "set PYTHONIOENCODING=utf-8\r\n"
                 f"{line} >> \"{home / 'logs' / (name + '.log')}\" 2>&1\r\n", encoding="utf-8")
    return f


def install(project: str, proxy_port: int, tsa: str | None, dry: bool = False) -> int:
    if sys.platform != "win32" and not dry:
        print("服務模式只支援 Windows（可加 --dry-run 看會執行哪些指令）")
        return 2
    if sys.platform == "win32" and not dry:
        from .etw_backend import is_admin
        if not is_admin():
            print("請用「以系統管理員身分執行」的終端機執行 sinotary service install")
            return 2
    home = programdata_home()
    proj = os.path.abspath(project)
    pid = project_id(proj)
    print(f"服務資料夾：{home}")
    if _user_writable(sys.executable) or _user_writable(os.path.dirname(os.path.dirname(__file__))):
        print("⚠ 警告：Python 或 sinotary 安裝在使用者可寫的位置，SYSTEM 執行它們有提權風險。"
              "正式部署請改裝到 Program Files 或使用打包好的執行檔。")
    if not dry:
        for sub in ("projects/" + pid, "keys", "logs", "bin"):
            (home / sub).mkdir(parents=True, exist_ok=True)
        cfg_p = home / "service.json"
        cfg = json.loads(cfg_p.read_text(encoding="utf-8")) if cfg_p.exists() else {"projects": {}}
        cfg["projects"][pid] = proj
        cfg["proxy_port"] = proxy_port
        cfg_p.write_text(json.dumps(cfg, indent=2, ensure_ascii=False), encoding="utf-8")
    # ACL：移除繼承；SYSTEM、Administrators 完全控制；Users 唯讀
    _run(["icacls", str(home), "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F",
          "/grant:r", "*S-1-5-32-544:(OI)(CI)F", "/grant:r", "*S-1-5-32-545:(OI)(CI)RX"], dry)

    obs_args = ["--project", proj, "observe"] + (["--tsa", tsa] if tsa else [])
    tasks = {f"Observer-{pid}": obs_args, "Proxy": ["proxy", "--port", str(proxy_port)]}
    rc = 0
    for name, args in tasks.items():
        launcher = home / "bin" / f"{name}.cmd" if dry else _launcher(home, name, args)
        tn = f"\\{TASK_FOLDER}\\{name}"
        rc |= _run(["schtasks", "/Create", "/F", "/TN", tn, "/SC", "ONSTART", "/RU", "SYSTEM", "/RL", "HIGHEST",
                    "/TR", str(launcher)], dry)
        rc |= _run(["schtasks", "/Run", "/TN", tn], dry)
    print("完成。觀察者會以 SYSTEM 身分使用 ETW；紀錄在上面的服務資料夾，一般使用者只能讀。")
    print(f"記得在專案執行 `sinotary init`（代理埠 {proxy_port}），hook 會自動找到服務模式的心跳。")
    return rc


def uninstall(project: str | None, dry: bool = False) -> int:
    names = ["Proxy"] + ([f"Observer-{project_id(os.path.abspath(project))}"] if project else [])
    rc = 0
    for n in names:
        rc |= _run(["schtasks", "/End", "/TN", f"\\{TASK_FOLDER}\\{n}"], dry)
        rc |= _run(["schtasks", "/Delete", "/F", "/TN", f"\\{TASK_FOLDER}\\{n}"], dry)
    print(f"紀錄保留在 {programdata_home()}，需要時請手動刪除。")
    return rc


def status() -> int:
    if sys.platform != "win32":
        print("服務模式只支援 Windows")
        return 0
    return subprocess.run(["schtasks", "/Query", "/TN", f"\\{TASK_FOLDER}\\", "/FO", "LIST"], check=False).returncode
