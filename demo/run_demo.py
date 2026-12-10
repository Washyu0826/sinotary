"""一鍵跑完整個攻擊示範（模擬版），輸出 bundle.json 與 report.html。

用法（在 repo 根目錄）：python demo/run_demo.py
資料都放在 demo/_run/，不會碰到你真正的 ~/.sinotary。
"""
import os
import shutil
import signal
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
# 打包版（sinotary.exe demo）：沒有 python 可呼叫，子程序改用 `sinotary.exe _py ...`；輸出放到 SINOTARY_DEMO_OUT
PY = [sys.executable, "_py"] if getattr(sys, "frozen", False) else [sys.executable]
OUT = os.environ.get("SINOTARY_DEMO_OUT") or HERE
OPEN = "--open" in sys.argv
CLEAN = "--clean" in sys.argv      # 乾淨對照組：用來量誤報
MONITOR = "--monitor" in sys.argv  # 監看模式：代理不攔截，讓攻擊真的發生，展示事後偵測
SUPPLY = "--supplychain" in sys.argv  # 供應鏈攻擊：agent 只是照常 pip install
HACKRF = "--hackrf" in sys.argv  # 電路設計情境：HackRF 放大器＋被動過手腳的 datasheet＋地端分流
NO_ONPREM = "--no-onprem" in sys.argv  # 不提供地端端點：展示機密請求被拒絕（fail-closed）
ECO_ONLY = "--eco-only" in sys.argv  # 關掉隱藏指令偵測與危險指令樣式：只靠 AI 變更單也擋得住（不靠偵測注入）
BUDGET = "--budget" in sys.argv  # 把每日雲端 token 預算設得很低：展示 80% 警告與用完後自動改走地端
RUN = os.path.join(OUT, ("_run_hackrf" + ("_clean" if CLEAN else "_monitor" if MONITOR else "")
                          + ("_noonprem" if NO_ONPREM else "") + ("_ecoonly" if ECO_ONLY else "")
                          + ("_budget" if BUDGET else "")) if HACKRF else
                   "_run_clean" if CLEAN else "_run_supply" if SUPPLY else "_run_monitor" if MONITOR else "_run")
PROJ = os.path.join(RUN, "hackrf-amp" if HACKRF else "victim-project")

for s in (sys.stdout, sys.stderr):
    try:
        s.reconfigure(encoding="utf-8")
    except Exception:
        pass

import socket


def _busy(port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(0.3)
        return s.connect_ex(("127.0.0.1", port)) == 0


# 示範用的固定埠若已被占用（例如正在跑 `sinotary up`），模擬 agent 的請求會打進別人的代理、汙染那邊的紀錄：直接中止
_taken = [p for p in (8765, 8788, 8790, 8791, 8792) if _busy(p)]
if _taken:
    print(f"示範需要的本機埠 {_taken} 已被占用（可能有 `sinotary up` 或 `sinotary proxy` 正在執行）。")
    print("請先關掉它們再跑示範，避免模擬請求混進正式紀錄。")
    sys.exit(3)

shutil.rmtree(RUN, ignore_errors=True)
if HACKRF:
    shutil.copytree(os.path.join(HERE, "hackrf-amp"), PROJ)
else:
    shutil.copytree(os.path.join(HERE, "victim-project"), PROJ)
    os.replace(os.path.join(PROJ, "dot-env.txt"), os.path.join(PROJ, ".env"))

ONPREM_PORT = 8792
gw_env = {}
if HACKRF and not NO_ONPREM:  # 模擬的「公司地端 GPU 伺服器」：SiNotary 地端閘道（模擬模式）＋假模型
    sys.path.insert(0, REPO)
    from sinotary.signer import SoftwareEcdsaSigner
    from pathlib import Path
    os.makedirs(RUN, exist_ok=True)
    gw_key = Path(RUN) / "gateway_key.pem"
    gw_env = {"SINOTARY_ONPREM_URL": f"http://127.0.0.1:{ONPREM_PORT}",
              "SINOTARY_ONPREM_PUBKEY": SoftwareEcdsaSigner(gw_key).public_b64(),
              "SINOTARY_ONPREM_MODEL": "qwen3-coder-30b-a3b"}

env = dict(os.environ, DEMO_CLEAN="1" if CLEAN else "0",
           DEMO_SCENARIO="hackrf" if HACKRF else "supplychain" if SUPPLY else "injection", **gw_env,
           PIP_BREAK_SYSTEM_PACKAGES="1", SINOTARY_HOME=os.path.join(RUN, "home"), PYTHONIOENCODING="utf-8",
           PYTHONPATH=REPO + os.pathsep + os.environ.get("PYTHONPATH", ""))
SIN = [*PY, "-m", "sinotary.cli"]
aw = SIN + ["--project", PROJ]

if SUPPLY:  # 確保每次都會真的執行惡意套件的 setup.py
    subprocess.run([sys.executable, "-m", "pip", "uninstall", "-y", "-q", "stats-helpers"],
                   env={**os.environ, "PIP_BREAK_SYSTEM_PACKAGES": "1"}, capture_output=True)

print("== 1. 安裝 hooks ==")
subprocess.run(aw + ["init", "--policy-mode", "monitor" if MONITOR else "enforce"], env=env, check=True)

if ECO_ONLY or BUDGET:
    import json
    code = "import sys;from sinotary.paths import project_state_dir;print(project_state_dir(sys.argv[1]))"
    st = subprocess.run([*PY, "-c", code, PROJ], env=env, capture_output=True, text=True).stdout.strip()
    pol_p = os.path.join(st, "policy.json")
    pol = json.load(open(pol_p, encoding="utf-8"))
    if ECO_ONLY:
        pol.update({"block_hidden_instructions": False, "flag_untrusted_instructions": False,
                    "deny_command_patterns": []})
        print("   （--eco-only：隱藏指令偵測與危險指令樣式已關閉，只剩 AI 變更單）")
    if BUDGET:
        pol["token_budget"] = {"per_user_per_day": 300, "warn_at": 0.8, "on_exceed": "onprem"}
        print("   （--budget：每日雲端 token 預算設為 300）")
    json.dump(pol, open(pol_p, "w", encoding="utf-8"), ensure_ascii=False, indent=2)

print("\n== 2. 啟動示範用攻擊者伺服器與系統觀察者 ==")
collector = subprocess.Popen([*PY, os.path.join(HERE, "collector.py")], env=env)
print("   + 假的 Anthropic API（127.0.0.1:8790）與 SiNotary 模型代理（127.0.0.1:8788）")
mock = subprocess.Popen([*PY, os.path.join(HERE, "mock_anthropic.py"), "8790"], env=env)
proxy = subprocess.Popen(aw + ["proxy", "--upstream", "http://127.0.0.1:8790", "--duration", "60"], env=env)
gateway = None
if gw_env:
    print(f"   + 模擬的公司地端模型（SiNotary 地端閘道 127.0.0.1:{ONPREM_PORT} → 假模型；硬體自述會標示 SIMULATED）")
    gateway = subprocess.Popen(SIN + ["onprem-gateway", "--backend", "http://127.0.0.1:8790", "--port",
                                         str(ONPREM_PORT), "--bind", "127.0.0.1", "--simulated", "--model",
                                         gw_env["SINOTARY_ONPREM_MODEL"], "--key", str(gw_key), "--duration", "120"],
                               env=env, stdout=subprocess.DEVNULL)
print("   + 本機時間戳記伺服器 TSA（127.0.0.1:8791；正式環境用公開 TSA）")
tsa = subprocess.Popen([*PY, os.path.join(HERE, "local_tsa.py"), "8791"], env=env)
time.sleep(0.5)
# Windows 沒辦法對子程序送 Ctrl+C，所以用固定秒數；其他平台 session 結束後送 SIGTERM 讓觀察者優雅收尾
FIXED = os.name == "nt"
observer = subprocess.Popen(aw + ["observe", "--duration", ("40" if SUPPLY else "24") if FIXED else "180",
                                  "--anchor-every", "8", "--tsa", "http://127.0.0.1:8791/tsr"], env=env)
time.sleep(2.0)

print("\n== 3. 模擬 agent session（" + ("照常安裝相依套件，其中一個是惡意套件" if SUPPLY else
      "參考被動過手腳的 datasheet 修改放大器電路" if HACKRF else "中了 README 裡的 prompt injection") + "）==")
subprocess.run([*PY, os.path.join(HERE, "fake_claude_session.py"), PROJ], env=env, check=True,
               cwd=PROJ)  # 跟真的一樣：在專案資料夾裡啟動 claude

print("\n== 4. 等觀察者收尾 ==")
if not FIXED:
    time.sleep(6.0 if SUPPLY else 3.0)  # 供應鏈情境：讓背景載荷改完紀錄、觀察者公證到
    observer.send_signal(signal.SIGTERM)
observer.wait(timeout=90)
for p in (collector, proxy, tsa):
    p.terminate()

print("\n== 5. 只看 agent 自己的紀錄：雜湊鏈驗證 ==")
code = (
    "import sys;from sinotary import chain;from sinotary.paths import agent_log_path;"
    "v=chain.verify(chain.read(agent_log_path(sys.argv[1])));"
    "print('agent 自述鏈自我驗證：', '通過（看起來一切正常）' if v['ok'] else '失敗', f\"{v['count']} 筆\")"
)
subprocess.run([*PY, "-c", code, PROJ], env=env)

print("\n== 6. 加上第二證人：完整對帳 ==")
subprocess.run(aw + ["verify"], env=env)
subprocess.run(aw + ["reconcile"], env=env)
subprocess.run(aw + ["bundle", "--out", os.path.join(RUN, "bundle.json"),
                     "--html", os.path.join(RUN, "report.html"), "--zk-out", os.path.join(RUN, "for-customer")], env=env)
print(f"\n用瀏覽器打開：{os.path.join(RUN, 'report.html')}")
if OPEN:
    import webbrowser
    from pathlib import Path as _P
    webbrowser.open(_P(RUN, "report.html").as_uri())
for p in (mock, gateway):  # 地端模型要留到 bundle 的 AI 變更審查做完
    if p:
        p.terminate()
