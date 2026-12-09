"""即時儀表板（代理提供的 /__sinotary/）與 sinotary up 的測試。用法：python tests/test_live.py"""
import http.client
import json
import os
import shutil
import sys
import tempfile
import threading
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
TMP = Path(tempfile.mkdtemp(prefix="sn_live_"))
os.environ["SINOTARY_HOME"] = str(TMP / "home")

from sinotary import chain, live, proxy  # noqa: E402
from sinotary.paths import agent_log_path, project_id, project_state_dir  # noqa: E402

ok = 0


def check(cond, msg):
    global ok
    if not cond:
        print("✗", msg)
        sys.exit(1)
    ok += 1
    print("✓", msg)


PROJ = TMP / "proj"
shutil.copytree(REPO / "demo" / "hackrf-amp", PROJ)
pid = project_id(PROJ)
st = project_state_dir(PROJ)
check(json.loads((st / "project.json").read_text(encoding="utf-8"))["path"] == str(PROJ.resolve()),
      "專案資料夾記下專案路徑（儀表板用來找回專案）")
chain.append(agent_log_path(PROJ), "SessionStart", {"session_id": "s1"})

srv = proxy.ProxyServer(0, "http://127.0.0.1:9", str(PROJ))
port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()


def get(path, host="127.0.0.1"):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    c.request("GET", path, headers={"Host": f"{host}:{port}"})
    r = c.getresponse()
    return r.status, dict(r.getheaders()), r.read()


s, h, _ = get("/__sinotary/")
check(s == 302 and h.get("location", "").endswith(f"/__sinotary/dashboard/{pid}"), "只有一個專案時首頁直接導到它的儀表板")
s, _, _ = get("/__sinotary/", host="evil.example")
check(s == 403, "Host 不是本機 → 拒絕（防 DNS rebinding）")
s, _, body = get(f"/__sinotary/dashboard/{pid}")
check(s == 200 and f'const LIVE_URL = "/__sinotary/bundle/{pid}.json";'.encode() in body, "儀表板頁面帶著即時資料網址")
s, _, _ = get("/__sinotary/dashboard/000000000000")
check(s == 404, "不存在的專案 → 404")
s, h, body = get(f"/__sinotary/bundle/{pid}.json")
b = json.loads(body)
check(s == 200 and b["format"] == "sinotary-bundle/2" and b.get("live"), "bundle 是即時版（不含 ZK、不呼叫 LLM）")
check(len(b["agent"]) == 1, "bundle 讀得到 agent 自述紀錄")
chain.append(agent_log_path(PROJ), "UserPromptSubmit", {"prompt": "把 R42 改成 22"})
for _ in range(40):  # 紀錄變了 → 背景重算 → 新版本
    s, h, body = get(f"/__sinotary/bundle/{pid}.json")
    if len(json.loads(body)["agent"]) == 2:
        break
    threading.Event().wait(0.5)
check(len(json.loads(body)["agent"]) == 2, "紀錄檔有變 → 自動重算出新的 bundle")
s, _, body = get("/__sinotary/health")
check(s == 200 and json.loads(body)["ok"], "health 端點仍正常")
srv.shutdown()
print(f"即時儀表板測試全部通過（{ok} 項）")
