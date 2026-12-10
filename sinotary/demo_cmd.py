"""`sinotary demo`：不需要 API 金鑰的完整示範（HackRF 三幕，模擬 agent＋模擬地端閘道）。

原始碼版直接跑 repo 的 demo/run_demo.py；打包版（sinotary.exe）把 demo/ 一起打包，
子程序用 `sinotary.exe _py ...` 代替 `python ...`（見 py_shim）。
"""
from __future__ import annotations

import os
import runpy
import sys
from pathlib import Path


def frozen() -> bool:
    return bool(getattr(sys, "frozen", False))


def demo_dir() -> Path:
    if frozen():
        return Path(getattr(sys, "_MEIPASS", "")) / "demo"
    return Path(__file__).resolve().parent.parent / "demo"


def run(out: str | None, open_report: bool = True) -> int:
    d = demo_dir()
    script = d / "run_demo.py"
    if not script.exists():
        print("找不到示範檔（demo/run_demo.py）。請用 sinotary.exe，或在 repo 原始碼資料夾執行。")
        return 2
    out_dir = Path(out or Path.home() / "sinotary-demo").resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    print("=" * 64)
    print(" SiNotary 示範（模擬 agent）")
    print(" 這是離線示範：AI agent、雲端模型、地端 GPU 都是模擬的，不需要 API 金鑰。")
    print(" 情境：HackRF One 放大器 U13，參考被動過手腳的應用筆記修改供電電阻。")
    print(f" 輸出資料夾：{out_dir}")
    print("=" * 64)
    os.environ["SINOTARY_DEMO_OUT"] = str(out_dir)
    argv = [str(script), "--hackrf"] + (["--open"] if open_report else [])
    old = sys.argv
    sys.argv = argv
    try:
        runpy.run_path(str(script), run_name="__main__")
    except SystemExit as e:
        return int(e.code or 0)
    finally:
        sys.argv = old
    return 0


def py_shim(argv: list[str]) -> int:
    """打包版的「python」：支援 `-c 程式碼`、`-m 模組`、`腳本.py` 三種用法。"""
    if not argv:
        return 2
    # 打包版不吃 PYTHONIOENCODING：Windows 主控台若是 cp1252／cp950，印到 emoji 會崩潰
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    if argv[0] == "-c":
        sys.argv = ["-c", *argv[2:]]
        exec(compile(argv[1], "<string>", "exec"), {"__name__": "__main__"})
        return 0
    if argv[0] == "-m":
        sys.argv = [argv[1], *argv[2:]]
        runpy.run_module(argv[1], run_name="__main__", alter_sys=True)
        return 0
    sys.argv = list(argv)
    sys.path.insert(0, os.path.dirname(os.path.abspath(argv[0])))
    runpy.run_path(argv[0], run_name="__main__")
    return 0
