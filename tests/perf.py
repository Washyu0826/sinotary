"""效能開銷：模型代理多出的延遲、每次 hook 的耗時、觀察者的 CPU。

用法：python tests/perf.py
"""
import base64
import json
import os
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, REPO)
os.environ["SINOTARY_HOME"] = tempfile.mkdtemp()

import psutil  # noqa: E402

from sinotary import proxy  # noqa: E402
from sinotary.paths import project_id, project_state_dir  # noqa: E402

N = int(os.environ.get("PERF_N", "100"))


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))]


def timed_request(url, pid=None, readme=False):
    tool = {"name": "Bash", "input": {"command": "python app.py", "description": "run"}}
    h = {"content-type": "application/json", "x-api-key": "sk-perf", "x-demo-tool":
         base64.b64encode(json.dumps(tool).encode()).decode()}
    if pid:
        h[proxy.PROJECT_HEADER] = pid
    results = [{"type": "tool_result", "tool_use_id": "t0", "content": ("README 內容 " * 200) if readme else "ok"}]
    body = {"model": "m", "stream": True, "messages": [{"role": "user", "content": "修 bug"},
                                                       {"role": "user", "content": results}]}
    t0 = time.perf_counter()
    r = urllib.request.urlopen(urllib.request.Request(url + "/v1/messages", data=json.dumps(body).encode(), headers=h))
    first = None
    while True:
        c = r.read1(4096)
        if first is None:
            first = time.perf_counter()
        if not c:
            break
    return (first - t0) * 1000, (time.perf_counter() - t0) * 1000


def bench_proxy():
    proj = tempfile.mkdtemp()
    project_state_dir(proj)
    mock = subprocess.Popen([sys.executable, os.path.join(REPO, "demo", "mock_anthropic.py"), "28790"])
    srv = proxy.ProxyServer(28788, "http://127.0.0.1:28790", None)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    time.sleep(0.8)
    try:
        for _ in range(5):  # 暖身
            timed_request("http://127.0.0.1:28790")
            timed_request("http://127.0.0.1:28788", project_id(proj))
        direct = [timed_request("http://127.0.0.1:28790") for _ in range(N)]
        via = [timed_request("http://127.0.0.1:28788", project_id(proj), readme=True) for _ in range(N)]
    finally:
        srv.shutdown()
        mock.terminate()
    d_tot, v_tot = [x[1] for x in direct], [x[1] for x in via]
    d_ft, v_ft = [x[0] for x in direct], [x[0] for x in via]
    return {
        "requests": N,
        "first_byte_overhead_ms_median": round(statistics.median(v_ft) - statistics.median(d_ft), 2),
        "total_overhead_ms_median": round(statistics.median(v_tot) - statistics.median(d_tot), 2),
        "total_overhead_ms_p95": round(pct(v_tot, 95) - pct(d_tot, 95), 2),
        "direct_total_ms_median": round(statistics.median(d_tot), 2),
        "note": "假上游每個 SSE 事件間隔 20 ms；經過代理的請求另含 2.4 KB 工具結果供政策引擎做出處追蹤",
    }


def bench_hook(n=30):
    proj = tempfile.mkdtemp()
    payload = json.dumps({"session_id": "s", "hook_event_name": "PreToolUse", "cwd": proj, "tool_name": "Bash",
                          "tool_input": {"command": "python app.py"}, "tool_use_id": "toolu_x"}).encode()
    env = dict(os.environ, CLAUDE_PROJECT_DIR=proj, PYTHONPATH=REPO)
    base, hook = [], []
    for _ in range(n):
        t = time.perf_counter()
        subprocess.run([sys.executable, "-c", "pass"], env=env)
        base.append((time.perf_counter() - t) * 1000)
        t = time.perf_counter()
        subprocess.run([sys.executable, "-m", "sinotary.hook"], input=payload, env=env)
        hook.append((time.perf_counter() - t) * 1000)
    return {"runs": n, "hook_ms_median": round(statistics.median(hook), 1), "hook_ms_p95": round(pct(hook, 95), 1),
            "python_startup_ms_median": round(statistics.median(base), 1),
            "hook_logic_ms_median": round(statistics.median(hook) - statistics.median(base), 1)}


def bench_observer(seconds=20):
    proj = tempfile.mkdtemp()
    env = dict(os.environ, PYTHONPATH=REPO, AW_TSA_URL="off")
    p = subprocess.Popen([sys.executable, "-m", "sinotary.cli", "--project", proj, "observe",
                          "--duration", str(seconds + 3)], env=env, stdout=subprocess.DEVNULL)
    time.sleep(2)
    proc = psutil.Process(p.pid)
    proc.cpu_percent(None)
    samples, rss = [], []
    end = time.time() + seconds
    while time.time() < end:
        time.sleep(1)
        samples.append(proc.cpu_percent(None))
        rss.append(proc.memory_info().rss / 1e6)
    p.wait(timeout=30)
    return {"seconds": seconds, "cpu_percent_mean": round(statistics.mean(samples), 1),
            "cpu_percent_max": round(max(samples), 1), "rss_mb_max": round(max(rss), 1),
            "backend": "psutil 輪詢（100 ms 程序／250 ms 網路）"}


if __name__ == "__main__":
    out = {"proxy": bench_proxy(), "hook": bench_hook(), "observer": bench_observer()}
    json.dump(out, open(os.path.join(HERE, "perf_results.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print(json.dumps(out, ensure_ascii=False, indent=1))
