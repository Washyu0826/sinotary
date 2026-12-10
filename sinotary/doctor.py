"""sinotary doctor：在真實 Windows 機器上逐項自我檢查，結果可以整段貼回給開發者。

每一項都獨立 try/except，某項失敗不影響其他項。輸出同時寫成 doctor.json。
"""
from __future__ import annotations

import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import time
import traceback
import urllib.request
from pathlib import Path

OK, WARN, FAIL, SKIP = "OK", "WARN", "FAIL", "SKIP"
ICON = {OK: "✔", WARN: "!", FAIL: "✘", SKIP: "-"}


class Doctor:
    def __init__(self, verbose: bool = False):
        self.results: list[dict] = []
        self.verbose = verbose

    def check(self, name: str, fn) -> None:
        t0 = time.perf_counter()
        try:
            status, detail, hint = fn()
        except Exception as e:  # 檢查本身出錯也要回報，不中斷
            status, detail, hint = FAIL, f"{type(e).__name__}: {e}", ""
            if self.verbose:
                detail += "\n" + traceback.format_exc()
        ms = round((time.perf_counter() - t0) * 1000)
        self.results.append({"check": name, "status": status, "detail": detail, "hint": hint, "ms": ms})
        line = f" {ICON[status]} {name:<28} {detail}"
        print(line)
        if hint and status in (WARN, FAIL):
            print(f"     → {hint}")


# ---------- 個別檢查 ----------

def c_python():
    v = sys.version.split()[0]
    frozen = getattr(sys, "frozen", False)
    if sys.version_info < (3, 10) and not frozen:
        return FAIL, f"Python {v}", "需要 Python 3.10 以上"
    return OK, f"Python {v}{'（打包版 sinotary.exe）' if frozen else ''} · {platform.platform()}", ""


def c_admin():
    from .etw_backend import is_admin
    if os.name != "nt":
        return SKIP, "不是 Windows", ""
    return (OK, "系統管理員", "") if is_admin() else (
        WARN, "一般使用者", "ETW 和服務模式需要「以系統管理員身分執行」終端機；一般模式仍可用輪詢")


def c_deps():
    missing = []
    for m in ("psutil", "watchdog", "cryptography", "asn1crypto"):
        try:
            __import__(m)
        except ImportError:
            missing.append(m)
    if os.name == "nt":
        try:
            __import__("etw")
        except ImportError:
            missing.append("pywintrace(etw)")
    return (FAIL, "缺少 " + ", ".join(missing), "pip install " + " ".join(m.split("(")[0] for m in missing)) \
        if missing else (OK, "相依套件齊全", "")


def _sign_roundtrip(sg) -> str:
    from .signer import verify
    msg = f"sinotary-doctor-{time.time()}"
    sig = sg.sign(msg)
    if not verify(sg.alg, sg.public_b64(), msg, sig):
        raise RuntimeError("簽章驗證失敗")
    if verify(sg.alg, sg.public_b64(), msg + "x", sig):
        raise RuntimeError("竄改後的訊息竟然驗證通過")
    return sg.alg


def c_tpm():
    if os.name != "nt":
        return SKIP, "不是 Windows（沒有 NCrypt）", ""
    from .signer import NCryptSigner, TPM_PROVIDER
    sg = NCryptSigner(TPM_PROVIDER, key_name="SiNotaryDoctorTest")
    try:
        alg = _sign_roundtrip(sg)
    finally:
        try:
            sg.delete()
        except Exception:
            pass
    return OK, f"TPM 金鑰建立、簽章、驗證成功（{alg}，測試金鑰已刪除）", ""


def c_sw_signer():
    import tempfile
    from .signer import SoftwareEcdsaSigner
    with tempfile.TemporaryDirectory() as d:
        alg = _sign_roundtrip(SoftwareEcdsaSigner(Path(d) / "k.pem"))
    return OK, f"軟體金鑰備援可用（{alg}）", ""


def c_etw():
    if os.name != "nt":
        return SKIP, "不是 Windows", ""
    from .etw_backend import EtwSource, is_admin
    if not is_admin():
        return SKIP, "需要系統管理員", "用系統管理員終端機重跑 sinotary doctor 才會測 ETW"
    seen, errors = [], []
    target = f"sinotary-doctor-{os.getpid()}"
    src = EtwSource(on_process=lambda p: seen.append(p), on_connect=lambda *a: None,
                    on_error=lambda e: errors.append(str(e)))
    src.start()
    try:
        time.sleep(1.5)
        subprocess.run(["cmd", "/c", "echo", target], capture_output=True)
        deadline = time.time() + 4
        while time.time() < deadline and not any(target in str(p) for p in seen):
            time.sleep(0.2)
    finally:
        src.stop()
    if errors:
        return FAIL, "ETW 錯誤：" + errors[0][:200], "確認沒有其他程式占用 NT Kernel Logger；可改用 --backend poll"
    hit = any(target in str(p) for p in seen)
    return (OK, f"ETW 抓到測試程序（共 {len(seen)} 個程序事件）", "") if hit else (
        WARN, f"ETW 有啟動但沒抓到測試程序（{len(seen)} 個事件）", "把這段輸出貼給開發者；可先用 --backend poll")


def c_port(port: int):
    def f():
        s = socket.socket()
        try:
            s.bind(("127.0.0.1", port))
        except OSError as e:
            return WARN, f"127.0.0.1:{port} 已被占用（{e}）", "可能 sinotary proxy 已在跑；否則用 --port 換一個"
        finally:
            s.close()
        return OK, f"127.0.0.1:{port} 可用", ""
    return f


def _tcp(host: str, port: int, timeout=5.0) -> str:
    ip = socket.gethostbyname(host)
    with socket.create_connection((ip, port), timeout=timeout):
        return ip


def c_anthropic():
    ip = _tcp("api.anthropic.com", 443)
    return OK, f"api.anthropic.com → {ip}:443 連得上", ""


def c_tsa():
    from .anchor import DEFAULT_TSA
    if DEFAULT_TSA in ("off", ""):
        return SKIP, "已關閉", ""
    from urllib.parse import urlparse
    u = urlparse(DEFAULT_TSA)
    _tcp(u.hostname, u.port or (443 if u.scheme == "https" else 80))
    return OK, f"時間戳記服務 {u.hostname} 連得上", ""


def c_onprem():
    from . import routing
    url = routing.onprem_url()
    if not url:
        return SKIP, "未設定 SINOTARY_ONPREM_URL（機密請求會用模擬端點）", "接上 AMD 後設定此環境變數再跑一次"
    info = routing.probe(url, timeout=10)
    if info.get("ok"):
        from .signer import fingerprint
        pinned = routing.onprem_config().get("pubkey")
        live = (info.get("attest") or {}).get("pub")
        if live and not pinned:
            return WARN, f"地端模型端點可用：{info.get('summary')}；但沒有釘選閘道公鑰，硬體自述無法驗章", \
                "把 AUP 上閘道啟動時印出的公鑰設成 SINOTARY_ONPREM_PUBKEY"
        if live and pinned != live:
            return FAIL, (f"地端端點可用，但閘道公鑰（{fingerprint(live)}，{live[:6]}…）"
                          f"不是 SINOTARY_ONPREM_PUBKEY 釘選的那一把（{fingerprint(pinned)}，{pinned[:6]}…）；"
                          "硬體自述會全部驗章失敗"), \
                "在 AUP 終端機看閘道啟動時印的公鑰（或閘道重開過就換了），確認後更新 SINOTARY_ONPREM_PUBKEY，再重開 sinotary up"
        if live:
            return OK, f"地端模型端點可用：{info.get('summary')}；閘道公鑰與釘選一致（{fingerprint(live)}）", ""
        return OK, f"地端模型端點可用：{info.get('summary')}", ""
    return FAIL, f"地端模型端點連不上：{info.get('error')}", "確認 AUP 伺服器有開、token 有設定在 SINOTARY_ONPREM_TOKEN"


def c_claude():
    exe = shutil.which("claude") or shutil.which("claude.cmd")
    if not exe:
        return WARN, "找不到 claude 指令", "npm install -g @anthropic-ai/claude-code（或官方安裝程式）"
    r = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=30)
    return OK, f"Claude Code {r.stdout.strip() or r.stderr.strip()}", ""


def c_kicad():
    from . import schdiff
    exe = schdiff.kicad_cli()
    if not exe:
        return WARN, "找不到 kicad-cli（電路差異會改用內建解析器）", "安裝 KiCad 7 以上可得到更準的線路比對"
    r = subprocess.run([exe, "version"], capture_output=True, text=True, timeout=30)
    return OK, f"kicad-cli {r.stdout.strip()}", ""


def c_zk():
    from . import zkp
    ok, why = zkp.available()
    if ok:
        r = subprocess.run([zkp.node(), "--version"], capture_output=True, text=True, timeout=30)
        return OK, f"可以產生零知識證明（Node {r.stdout.strip()}；金鑰 {zkp.zk_dir()}）", ""
    return WARN, f"無法產生零知識證明：{why}", ("安裝 Node.js 18 以上；把 eco_scope.zkey、eco_scope.wasm 放到 repo 的 zk\\ "
                                         "或 %USERPROFILE%\\.sinotary\\zk（或設定 SINOTARY_ZK_DIR）。驗證證明不受影響。")


def c_budget():
    from . import budget, policy
    st = budget.status(policy.load(None))
    return OK, f"計量帳號 {st['user']}；今天雲端 {st['cloud']['tokens']:,} token、地端 {st['onprem']['tokens']:,} token", ""


def c_home():
    from .paths import home_dir
    d = home_dir()
    d.mkdir(parents=True, exist_ok=True)
    p = d / ".doctor-write-test"
    p.write_text("ok", encoding="utf-8")
    p.unlink()
    return OK, f"資料夾可寫入：{d}", ""


def run(port: int = 8788, out: str | None = None, verbose: bool = False) -> int:
    from .proxy import DEFAULT_PORT
    port = port or DEFAULT_PORT
    print("SiNotary doctor — 逐項自我檢查\n")
    d = Doctor(verbose)
    d.check("Python／作業系統", c_python)
    d.check("系統管理員權限", c_admin)
    d.check("相依套件", c_deps)
    d.check("資料夾寫入", c_home)
    d.check("TPM 硬體金鑰", c_tpm)
    d.check("軟體金鑰備援", c_sw_signer)
    d.check("ETW 核心事件", c_etw)
    d.check("代理埠", c_port(port))
    d.check("Anthropic API 連線", c_anthropic)
    d.check("RFC 3161 時間戳記服務", c_tsa)
    d.check("地端模型端點（AMD）", c_onprem)
    d.check("Claude Code", c_claude)
    d.check("KiCad", c_kicad)
    d.check("零知識證明（Node＋金鑰）", c_zk)
    d.check("Token 計量", c_budget)
    fails = [r for r in d.results if r["status"] == FAIL]
    warns = [r for r in d.results if r["status"] == WARN]
    print(f"\n結果：{len(d.results) - len(fails) - len(warns)} 項通過、{len(warns)} 項警告、{len(fails)} 項失敗")
    out = out or str(Path.cwd() / "sinotary-doctor.json")
    try:
        Path(out).write_text(json.dumps({"ts": time.time(), "results": d.results}, ensure_ascii=False, indent=1),
                             encoding="utf-8")
        print(f"完整結果已存到 {out}，有問題時把這個檔案或上面的輸出貼給開發者。")
    except OSError:
        pass
    return 1 if fails else 0
