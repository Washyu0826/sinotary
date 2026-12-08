"""在非 Windows 上驗證 ETW 事件解析（餵 pywintrace 格式的假事件）。"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sinotary.etw_backend import EtwSource, KERNEL_NETWORK, KERNEL_PROCESS  # noqa: E402


def test_parse():
    procs, conns = [], []
    src = EtwSource(procs.append, lambda *a: conns.append(a))
    src._callback((1, {"EventHeader": {"ProviderId": KERNEL_PROCESS}, "Task Name": "PROCESSSTART",
                       "ProcessID": "0x1A2C", "ParentProcessID": "4412",
                       "ImageName": r"\Device\HarddiskVolume3\Program Files\Git\usr\bin\bash.exe"}))
    src._callback((2, {"EventHeader": {"ProviderId": KERNEL_PROCESS}, "Task Name": "PROCESSSTOP", "ProcessID": "1"}))
    src._callback((12, {"EventHeader": {"ProviderId": KERNEL_NETWORK}, "Task Name": "KERNEL_NETWORK_TASK_TCPIP",
                        "PID": "6700", "daddr": "93.184.216.34", "dport": "443"}))
    assert procs == [{"pid": 0x1A2C, "ppid": 4412, "session": None, "etw_event_id": 1,
                      "image": r"\Device\HarddiskVolume3\Program Files\Git\usr\bin\bash.exe"}]
    assert conns == [(6700, "93.184.216.34", 443)]
    assert src.counts == {"process": 1, "network": 1, "other": 0}


if __name__ == "__main__":
    test_parse()
    print("ETW 解析測試通過")
