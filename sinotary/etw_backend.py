"""Windows ETW（Event Tracing for Windows）即時事件來源。

為什麼要 ETW：psutil 輪詢每 100 ms 掃一次，壽命比這短的程序（例如 agent 一閃而過的 `curl`）會漏掉。
ETW 由核心在程序建立／TCP 連線「當下」送事件，不會漏。需要系統管理員權限（或以服務身分執行）。

使用的 provider：
  Microsoft-Windows-Kernel-Process {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}  keyword 0x10（PROCESS）
      ProcessStart：ProcessID、ParentProcessID、CreateTime、ImageName（沒有命令列 → 收到當下用 psutil 補）
  Microsoft-Windows-Kernel-Network {7DD42A49-5329-4832-8DFD-43D979153A88}
      TCP 連線事件：PID、daddr、dport

依賴 pywintrace（`pip install pywintrace`，匯入名稱 `etw`）。拿不到權限或套件時 start() 會丟例外，
observer 會自動退回 psutil 輪詢並在紀錄裡註明。
"""
from __future__ import annotations

import ctypes
import os
import sys
import threading
from typing import Callable

KERNEL_PROCESS = "{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}"
KERNEL_NETWORK = "{7DD42A49-5329-4832-8DFD-43D979153A88}"
KW_PROCESS = 0x10
KW_NETWORK_ALL = 0xFFFFFFFF
# 1 = ProcessStart；12／28 = TCP 連線（IPv4／IPv6）；15／31 = TCP accept。
# 只收這幾種，避免把整台機器的每個封包送收事件都拉進 Python 解析。設 AW_ETW_ALL_EVENTS=1 可關掉過濾。
EVENT_IDS = [1, 12, 15, 28, 31]


def is_admin() -> bool:
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _get(d: dict, *names, default=None):
    """pywintrace 給的欄位名稱大小寫會因 Windows 版本而異，統一不分大小寫取值。"""
    low = {str(k).lower(): v for k, v in d.items()}
    for n in names:
        v = low.get(n.lower())
        if v not in (None, ""):
            return v
    return default


def _int(v, default=None):
    if v is None:
        return default
    try:
        return int(v, 0) if isinstance(v, str) else int(v)
    except (TypeError, ValueError):
        return default


class EtwSource:
    """把 ETW 事件轉成 observer 的兩個 callback：on_process(hint) 與 on_connect(pid, ip, port)。"""

    def __init__(self, on_process: Callable[[dict], None], on_connect: Callable[[int, str, int], None],
                 on_error: Callable[[str, Exception], None] | None = None):
        self.on_process, self.on_connect = on_process, on_connect
        self.on_error = on_error or (lambda where, e: None)
        self.job = None
        self.counts = {"process": 0, "network": 0, "other": 0}
        self.lock = threading.Lock()

    def start(self) -> None:
        if sys.platform != "win32":
            raise OSError("ETW 只在 Windows 上可用")
        if not is_admin():
            raise PermissionError("ETW 核心事件需要系統管理員權限（請用系統管理員開終端機，或安裝成服務）")
        import etw  # pywintrace
        providers = [
            etw.ProviderInfo("Microsoft-Windows-Kernel-Process", etw.GUID(KERNEL_PROCESS), any_keywords=KW_PROCESS),
            etw.ProviderInfo("Microsoft-Windows-Kernel-Network", etw.GUID(KERNEL_NETWORK), any_keywords=KW_NETWORK_ALL),
        ]
        ids = None if os.environ.get("AW_ETW_ALL_EVENTS") else EVENT_IDS
        self.job = etw.ETW(session_name=f"SiNotary-{os.getpid()}", providers=providers,
                           event_callback=self._callback, event_id_filters=ids)
        self.job.start()

    def stop(self) -> None:
        if self.job is not None:
            try:
                self.job.stop()
            except Exception as e:
                self.on_error("etw_stop", e)
            self.job = None

    def _callback(self, x) -> None:
        try:
            event_id, data = x[0], x[1]
            header = data.get("EventHeader", {}) if isinstance(data, dict) else {}
            provider = str(header.get("ProviderId", "")).upper()
            task = str(_get(data, "Task Name", default="")).upper()
            if KERNEL_PROCESS[1:-1] in provider or task.startswith("PROCESSSTART"):
                if task and not task.startswith("PROCESSSTART"):
                    return
                pid = _int(_get(data, "ProcessID", "ProcessId"))
                if pid is None:
                    return
                with self.lock:
                    self.counts["process"] += 1
                self.on_process({
                    "pid": pid, "ppid": _int(_get(data, "ParentProcessID", "ParentProcessId")),
                    "image": str(_get(data, "ImageName", default="")),
                    "session": _int(_get(data, "SessionID", "SessionId")),
                    "etw_event_id": event_id,
                })
                return
            daddr = _get(data, "daddr")
            if daddr is not None:
                pid = _int(_get(data, "PID", "ProcessId"))
                port = _int(_get(data, "dport"), 0)
                if pid is None:
                    return
                with self.lock:
                    self.counts["network"] += 1
                self.on_connect(pid, str(daddr), port)
                return
            with self.lock:
                self.counts["other"] += 1
        except Exception as e:  # ETW callback 不能丟例外，不然整個 session 會停
            self.on_error("etw_callback", e)
