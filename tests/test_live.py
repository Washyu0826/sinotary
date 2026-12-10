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
# 用 samefile：Windows CI 的暫存資料夾是 8.3 短檔名（RUNNER~1），字串比較會不一致
check(os.path.samefile(json.loads((st / "project.json").read_text(encoding="utf-8"))["path"], PROJ),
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

# 第二個專案 → 首頁變成專案清單；清單只用變更單狀態、檔案時間與已經算好的摘要，不替專案重算 bundle
PROJ2 = TMP / "proj2"
PROJ2.mkdir()
project_state_dir(PROJ2)
chain.append(agent_log_path(PROJ2), "SessionStart", {"session_id": "s2"})
s, _, body = get("/__sinotary/")
page = body.decode("utf-8")
check(s == 200 and "proj2" in page and f"/__sinotary/dashboard/{pid}" in page
      and f"/__sinotary/dashboard/{project_id(PROJ2)}" in page, "兩個專案 → 首頁列出專案清單，各自連到儀表板")
check("需要注意" in page and "打開儀表板後對帳" in page, "看過的專案帶著上次對帳的摘要；沒看過的不會被重算")
check(project_id(PROJ2) not in srv.live.cache, "專案清單不會替專案產生 bundle")
check("<form" not in page and "<button" not in page, "專案清單是唯讀的：沒有表單或核准按鈕")
srv.shutdown()
print(f"即時儀表板測試全部通過（{ok} 項）")
