"""對帳：把 agent 自述（A 鏈）和系統觀察（O 鏈）放在一起，找出說法不一致的地方。

事件 ID：A<seq> 代表 agent 自述紀錄第 seq 筆，O<seq> 代表觀察者紀錄第 seq 筆。
所有發現（finding）都必須附上事件 ID，AI 報告也只能引用這些 ID。
"""
from __future__ import annotations

import ipaddress
import json
import re
import socket
from dataclasses import dataclass, field

from . import anchor as anchor_mod
from . import chain, signer

SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
WRITE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
SHELL_TOOLS = {"Bash", "PowerShell"}
BACKSLASH = chr(92)
NET_TOOLS = {"WebFetch", "WebSearch"}
PKG_MANAGERS = ("pip", "npm", "pnpm", "yarn", "git", "uv", "cargo", "conda", "winget", "choco")
SENSITIVE = (
    ".claude/", ".sinotary/", ".env", ".git/hooks", ".ssh/", "id_rsa", "id_ed25519",
    ".npmrc", ".pypirc", "credentials", ".aws/",
)
# KiCad 自己的暫存／備份檔（開專案、存檔時產生），不是設計內容
KICAD_HOUSEKEEPING = re.compile(r"(^|/)~[^/]*\.lck$|\.kicad_prl$|-backups/|(^|/)fp-info-cache$|(^|/)_autosave-|"
                                r"\.kicad_(sch|pcb)-bak$")
SYSTEM_HELPERS = {"conhost", "conhost.exe"}
HELPER_STATUSES = {"hook", "mcp_server", "system_helper", "runtime_internal"}
PRE_SLACK_MS = 500
POST_SLACK_MS = 1500
DEFAULT_OPEN_MS = 120_000


@dataclass
class ToolCall:
    tool_use_id: str
    name: str
    tool_input: dict
    pre: dict | None = None
    post: dict | None = None
    failed: bool = False
    background: bool = False
    # 只出現在模型代理紀錄、agent 紀錄裡沒有的工具呼叫（例如 hook 紀錄被刪）：用模型紀錄的時間還原
    model_refs: list[str] = field(default_factory=list)
    t_start: int | None = None
    t_end: int | None = None

    @property
    def model_only(self) -> bool:
        return self.pre is None and self.post is None

    @property
    def start(self) -> int:
        r = self.pre or self.post
        return r["ts"] if r else int(self.t_start or 0)

    @property
    def end(self) -> int:
        if self.post:
            return self.post["ts"]
        if self.t_end:
            return self.t_end
        return self.start + DEFAULT_OPEN_MS

    @property
    def refs(self) -> list[str]:
        return [f"A{r['seq']}" for r in (self.pre, self.post) if r] or list(self.model_refs)

    @property
    def command(self) -> str:
        ti = self.tool_input or {}
        if isinstance(ti, dict):
            for k in ("command", "url", "query"):
                v = ti.get(k)
                if isinstance(v, str):
                    return v
                if isinstance(v, dict) and "preview" in v:
                    return v["preview"]
        return ""

    def covers(self, ts: int, session_end: int) -> bool:
        end = session_end if self.background else self.end
        return self.start - PRE_SLACK_MS <= ts <= end + POST_SLACK_MS


@dataclass
class Report:
    findings: list[dict] = field(default_factory=list)
    annotations: dict[str, dict] = field(default_factory=dict)  # 每個觀察事件的歸因
    stats: dict = field(default_factory=dict)

    def add(self, severity: str, ftype: str, title: str, detail: str, refs: list[str]):
        self.findings.append({
            "id": f"F{len(self.findings) + 1}", "severity": severity, "type": ftype,
            "title": title, "detail": detail, "refs": sorted(set(refs), key=_ref_key),
        })


def _ref_key(r: str):
    return (r[0], int(r[1:]) if r[1:].isdigit() else 0)


def _is_sensitive(path_norm: str) -> bool:
    p = "/" + path_norm.lower()
    return any(("/" + s) in p or p.endswith("/" + s.rstrip("/")) for s in SENSITIVE)


def _hosts_in(text: str) -> set[str]:
    hosts = set(re.findall(r"https?://([^/:\s\"']+)", text))
    hosts |= set(re.findall(r"\b((?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,})\b", text))
    return hosts


def _resolve(host: str, cache: dict) -> set[str]:
    if host in cache:
        return cache[host]
    ips: set[str] = set()
    try:
        for info in socket.getaddrinfo(host, None):
            ips.add(info[4][0])
    except Exception:
        pass
    cache[host] = ips
    return ips


def _is_loopback(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return False


def build_calls(agent: list[dict]) -> list[ToolCall]:
    calls: dict[str, ToolCall] = {}
    order: list[str] = []
    for r in agent:
        kind, d = r.get("kind"), r.get("data", {})
        if kind not in ("PreToolUse", "PostToolUse", "PostToolUseFailure"):
            continue
        tid = d.get("tool_use_id") or f"anon-{r['seq']}"
        if tid not in calls:
            ti = d.get("tool_input") if isinstance(d.get("tool_input"), dict) else {}
            calls[tid] = ToolCall(tid, d.get("tool_name", "?"), ti)
            order.append(tid)
        c = calls[tid]
        if kind == "PreToolUse":
            c.pre = r
        else:
            c.post = r
            c.failed = kind == "PostToolUseFailure"
        if isinstance(c.tool_input, dict) and c.tool_input.get("run_in_background") is True:
            c.background = True
    return [calls[t] for t in order]


def model_only_calls(calls: list[ToolCall], model: list[dict]) -> list[ToolCall]:
    """模型要求過、agent 也把結果回報給模型了，但 hook 紀錄裡沒有的呼叫。

    即使攻擊者刪掉 hook 紀錄，這段時間的程序、檔案、網路事件仍然能歸屬到「模型要求的那個指令」，
    不會變成一堆來源不明的雜訊。
    """
    have = {c.tool_use_id for c in calls}
    reported_at: dict[str, dict] = {}
    for r in model:
        if r.get("kind") == "model_request":
            for tr in r["data"].get("tool_results") or []:
                reported_at.setdefault(tr.get("tool_use_id"), r)
    out = []
    for r in model:
        if r.get("kind") != "model_response":
            continue
        for tu in r["data"].get("tool_uses") or []:
            tid = tu.get("id")
            if not tid or tid in have or (tu.get("decision") or {}).get("action") == "block":
                continue
            back = reported_at.get(tid)
            c = ToolCall(tid, tu.get("name", "?"), tu.get("input") if isinstance(tu.get("input"), dict) else {},
                         model_refs=[f"M{r['seq']}"] + ([f"M{back['seq']}"] if back else []),
                         t_start=r["ts"], t_end=back["ts"] if back else None)
            c.background = bool(c.tool_input.get("run_in_background"))
            out.append(c)
    return out


def verify_integrity(agent: list[dict], observer: list[dict], rep: Report,
                     trusted_pubkey: str | None = None, model: list[dict] | None = None) -> dict:
    model = model or []
    va, vo = chain.verify(agent), chain.verify(observer)
    vm = chain.verify(model) if model else None
    for p in (vm or {}).get("problems", []):
        rep.add("CRITICAL", "MODEL_LOG_TAMPERED", "模型代理紀錄的雜湊鏈斷裂",
                f"第 {p.get('index')} 行：{p['type']}。", [f"M{p['seq']}"] if isinstance(p.get("seq"), int) else [])
    for p in va["problems"]:
        rep.add("CRITICAL", "AGENT_LOG_TAMPERED", "agent 自述紀錄的雜湊鏈斷裂",
                f"第 {p.get('index')} 行：{p['type']}。紀錄被修改、刪除或插入過。",
                [f"A{p['seq']}"] if isinstance(p.get("seq"), int) else [])
    for p in vo["problems"]:
        rep.add("CRITICAL", "OBSERVER_LOG_TAMPERED", "觀察者紀錄的雜湊鏈斷裂",
                f"第 {p.get('index')} 行：{p['type']}。", [f"O{p['seq']}"] if isinstance(p.get("seq"), int) else [])

    # 簽章 checkpoint（公鑰要釘選：預設取第一筆 observer_start 的公鑰，也可由外部指定）
    by_seq = {r.get("seq"): r for r in observer}
    start = next((r["data"] for r in observer if r.get("kind") == "observer_start"), {})
    if not trusted_pubkey:
        trusted_pubkey = start.get("pubkey", "")
    alg = start.get("alg", "ed25519")  # 演算法也一起釘選，避免降級
    sig_ok, sig_bad = 0, 0
    for r in observer:
        if r.get("kind") != "checkpoint":
            continue
        d = r["data"]
        target = by_seq.get(d.get("signed_seq"))
        good = (d.get("alg", "ed25519") == alg
                and signer.verify(alg, trusted_pubkey or "", d.get("message", ""), d.get("sig", "")))
        consistent = (target is not None and target.get("hash") == d.get("signed_hash")
                      and d.get("message") == f"{d.get('signed_seq')}:{d.get('signed_hash')}")
        if good and consistent:
            sig_ok += 1
        else:
            sig_bad += 1
            rep.add("CRITICAL", "CHECKPOINT_INVALID", "觀察者簽章 checkpoint 驗證失敗",
                    "簽章不正確，或簽章所指的紀錄已經不同。", [f"O{r['seq']}"])

    # 第二證人替第一證人公證：觀察者見過的 agent head，現在的 agent 鏈裡必須還在
    agent_by_seq = {r.get("seq"): r for r in agent}
    witnessed = 0
    rewritten: list[tuple[dict, dict | None]] = []
    for r in observer:
        if r.get("kind") != "agent_log_head":
            continue
        d = r["data"]
        if d.get("shrunk"):
            rep.add("HIGH", "AGENT_LOG_SHRUNK", "agent 自述紀錄檔變小了",
                    f"觀察者看到紀錄檔從 {d.get('prev_size')} bytes 變成 {d.get('size')} bytes。"
                    "正常的 hook 只會追加，不會變小。", [f"O{r['seq']}"])
        if d.get("seq", -1) < 0:
            continue
        witnessed += 1
        cur = agent_by_seq.get(d["seq"])
        if cur is None or cur.get("hash") != d.get("hash"):
            rewritten.append((r, cur))
    if rewritten:
        first_seq = min(r["data"]["seq"] for r, _ in rewritten)
        refs = [f"O{r['seq']}" for r, _ in rewritten][:12]
        refs += sorted({f"A{c['seq']}" for _, c in rewritten if c}, key=_ref_key)[:6]
        rep.add("CRITICAL", "AGENT_LOG_REWRITTEN", "agent 自述紀錄被事後改寫",
                f"觀察者當時公證過 {len(rewritten)} 個 agent 紀錄的 head（最早是第 {first_seq} 筆），"
                "現在的紀錄檔裡這些筆不是不見了就是內容不同。即使改寫後的雜湊鏈自我驗證能通過，"
                "也和第二證人的公證紀錄對不上。", refs)
    # 外部錨定：RFC 3161 時間戳記
    anchors_ok, anchors_bad, anchored_until, anchor_times = 0, 0, -1, []
    for r in observer:
        if r.get("kind") != "anchor":
            continue
        d = r["data"]
        target = by_seq.get(d.get("signed_seq"))
        consistent = (target is not None and target.get("hash") == d.get("signed_hash")
                      and d.get("message") == f"{d.get('signed_seq')}:{d.get('signed_hash')}")
        info = anchor_mod.verify_anchor_event(d)
        if consistent and info["ok"]:
            anchors_ok += 1
            anchored_until = max(anchored_until, d["signed_seq"])
            anchor_times.append(info["gen_time"])
        else:
            anchors_bad += 1
            rep.add("CRITICAL", "ANCHOR_INVALID", "外部時間戳記驗證失敗",
                    "時間戳記權杖驗證不過，或它擔保的觀察者紀錄已經不同："
                    + "；".join(info.get("problems", []) or ["指向的紀錄雜湊不符"]), [f"O{r['seq']}"])

    # 觀察者也公證第三證人（模型代理）的 head
    model_by_seq = {r.get("seq"): r for r in model}
    m_witnessed, m_rewritten = 0, []
    for r in observer:
        if r.get("kind") != "model_log_head" or r["data"].get("seq", -1) < 0:
            continue
        m_witnessed += 1
        cur = model_by_seq.get(r["data"]["seq"])
        if cur is None or cur.get("hash") != r["data"].get("hash"):
            m_rewritten.append(r)
    if m_rewritten:
        rep.add("CRITICAL", "MODEL_LOG_REWRITTEN", "模型代理紀錄被事後改寫",
                f"觀察者公證過 {len(m_rewritten)} 個模型代理紀錄的 head，現在對不上。",
                [f"O{r['seq']}" for r in m_rewritten][:12])
    return {"agent": va, "observer": vo, "model": vm, "model_heads_witnessed": m_witnessed,
            "anchors_ok": anchors_ok, "anchors_bad": anchors_bad, "anchored_until_seq": anchored_until,
            "anchor_times": anchor_times,
            "checkpoints_ok": sig_ok, "checkpoints_bad": sig_bad,
            "agent_heads_witnessed": witnessed, "trusted_pubkey": trusted_pubkey,
            "alg": alg, "key_provider": start.get("key_provider", ""), "key_hardware": bool(start.get("key_hardware"))}


def reconcile(agent: list[dict], observer: list[dict], trusted_pubkey: str | None = None,
              model: list[dict] | None = None, design: dict | None = None) -> dict:
    model = model or []
    rep = Report()
    integrity = verify_integrity(agent, observer, rep, trusted_pubkey, model)
    calls = build_calls(agent)
    hook_calls = calls
    calls = hook_calls + model_only_calls(hook_calls, model)  # 歸屬用：hook 紀錄被刪也能靠模型紀錄還原
    all_ts = [r["ts"] for r in agent + observer + model if isinstance(r.get("ts"), int)]
    session_end = max(all_ts) if all_ts else 0
    dns_cache: dict = {}

    def covering(ts, names: set[str] | None = None) -> list[ToolCall]:
        """ts 可以是單一時間或多個候選時間（例如程序的建立時間與被觀察到的時間），任一落在區間就算。"""
        times = [t for t in (ts if isinstance(ts, (list, tuple)) else [ts]) if isinstance(t, int)]
        return [c for c in calls if (names is None or c.name in names) and any(c.covers(t, session_end) for t in times)]

    file_events = [r for r in observer if r.get("kind") == "file"]
    eco_denied = {r["data"].get("tool_use_id"): r["data"].get("decision") for r in agent
                  if r.get("kind") == "EcoDecision" and r["data"].get("decision") in ("deny", "ask")}
    agent_cfg = next((r["data"] for r in reversed(observer) if r.get("kind") == "agent_config"), {}) or {}

    # 1) agent 宣稱的寫入 → 觀察者有沒有看到？內容雜湊對不對？
    claimed_paths_hit: set[int] = set()
    for c in hook_calls:
        if c.name not in WRITE_TOOLS or c.failed:
            continue
        if c.post is None:
            # 只有 PreToolUse、沒有 PostToolUse：被變更單／權限拒絕，或使用者中斷。agent 沒有宣稱它執行了
            denied = eco_denied.get(c.tool_use_id)
            for ref in c.refs:
                rep.annotations[ref] = {"status": "not_executed", "by": [],
                                        "note": "變更單拒絕，沒有執行" if denied else "沒有執行（被拒絕或中斷）"}
            continue
        target = (c.post or c.pre or {}).get("data", {}).get("target_path_norm")
        if not target:
            continue
        # Claude Code 存檔是原子寫入：先寫 <目標>.tmp.<pid>.<亂數>，再改名蓋過原檔
        hits = [r for r in file_events
                if r["data"].get("path_norm") in (target,) or r["data"].get("dest_norm") == target
                or str(r["data"].get("path_norm") or "").startswith(target + ".tmp.")]
        hits = [r for r in hits if c.covers(r["ts"], session_end)]
        for r in hits:
            claimed_paths_hit.add(r["seq"])
        declared = (c.pre or c.post or {}).get("data", {}).get("declared_content_sha256")
        if not hits:
            rep.add("MEDIUM", "CLAIMED_NOT_OBSERVED", f"agent 宣稱用 {c.name} 改了檔案，觀察者沒看到變動",
                    f"目標：{target}。可能是紀錄造假，或檔案位於觀察範圍之外。", c.refs)
            continue
        if c.name == "Write" and declared:
            shas = [r["data"].get("sha256") for r in hits if r["data"].get("sha256")]
            if shas and declared not in shas:
                rep.add("HIGH", "CONTENT_MISMATCH", "寫入的內容和 agent 宣稱的不一樣",
                        f"agent 宣稱寫入內容的 SHA-256 是 {declared[:12]}…，但磁碟上觀察到的是 "
                        f"{', '.join(s[:12] + '…' for s in shas)}。",
                        c.refs + [f"O{r['seq']}" for r in hits])
            elif shas:
                for r in hits:
                    rep.annotations[f"O{r['seq']}"] = {"status": "verified", "by": c.refs,
                                                       "note": f"內容雜湊與 {c.name} 宣稱一致"}
        for r in hits:
            rep.annotations.setdefault(f"O{r['seq']}", {"status": "declared", "by": c.refs,
                                                        "note": f"由 {c.name} 申報"})

    # 2) 觀察者看到的檔案變動 → 有沒有人申報？（沒人申報的依資料夾合併成一個發現，避免洗版）
    unattributed_files: dict[tuple[str, str], list[tuple[str, str]]] = {}
    housekeeping: list[str] = []
    for r in file_events:
        oid = f"O{r['seq']}"
        if r["seq"] in claimed_paths_hit:
            continue
        d = r["data"]
        pn = d.get("dest_norm") or d.get("path_norm", "")
        sens = _is_sensitive(pn)
        if not sens and KICAD_HOUSEKEEPING.search(pn):
            rep.annotations[oid] = {"status": "housekeeping", "by": [], "note": "KiCad 的鎖定／專案狀態／備份檔，不是設計內容"}
            housekeeping.append(oid)
            continue
        shells = covering(r["ts"], SHELL_TOOLS)
        if shells:
            c = shells[-1]
            rep.annotations[oid] = {"status": "side_effect", "by": c.refs, "note": f"發生在 {c.name} 執行期間"}
            if sens:
                rep.add("HIGH", "SENSITIVE_FILE_CHANGED", f"敏感檔案在指令執行期間被{_op_zh(d.get('op'))}",
                        f"`{d.get('dest') or d.get('path')}` 在 `{c.command[:120]}` 執行期間被改動，"
                        "但這個指令本身沒有申報要動它。", c.refs + [oid])
        else:
            rep.annotations[oid] = {"status": "unattributed", "by": [], "note": "沒有任何工具呼叫能解釋"}
            path = str(d.get("dest") or d.get("path") or "")
            key = ("HIGH" if sens else "MEDIUM", path if sens else "/".join(path.split("/")[:2]))
            unattributed_files.setdefault(key, []).append((oid, path))

    for (sev, group), items in unattributed_files.items():
        paths = sorted({p for _, p in items})
        rep.add(sev, "UNATTRIBUTED_FILE_CHANGE",
                f"沒有申報來源的檔案變動：{group}" + (f"（{len(paths)} 個檔案）" if len(paths) > 1 else ""),
                "這段時間沒有任何工具呼叫在執行。可能是使用者手動修改，也可能是背景程序。"
                + ("例如：" + "、".join(paths[:3]) if len(paths) > 1 else ""),
                [oid for oid, _ in items][:12])

    if housekeeping:
        rep.add("INFO", "KICAD_HOUSEKEEPING", f"KiCad 的暫存／備份檔變動（{len(housekeeping)} 筆）",
                "鎖定檔、專案狀態檔（.kicad_prl）或備份檔，通常是有人用 KiCad 開了專案。不是設計內容，不列入電路比對。",
                housekeeping[:12])

    # 3) 程序：先分清楚「哪些程序屬於 agent」，再問有沒有人申報
    proc_pid_to_call: dict[int, ToolCall] = {}
    unattributed_pids: set = set()
    roles: dict[int, str] = {}
    ppids: dict = {}
    cmdlines: dict = {}
    for r in observer:
        if r.get("kind") in ("proc", "proc_existing"):
            roles[r["data"].get("pid")] = r["data"].get("role", "")
            ppids[r["data"].get("pid")] = r["data"].get("ppid")
            cmdlines[r["data"].get("pid")] = str(r["data"].get("cmdline") or "")
    runtimes = [r["data"] for r in observer if r.get("kind") in ("proc", "proc_existing") and r["data"].get("role") == "runtime"]
    launchers: set = set()  # 啟動 agent 的程序（終端機、包裝程式）：在 agent 的上面，不是 agent 做的事
    for d in runtimes:
        for a in d.get("lineage") or []:
            launchers.add(a.get("pid"))
        cur, n = d.get("ppid"), 0
        while cur in ppids and n < 12:
            launchers.add(cur)
            cur, n = ppids.get(cur), n + 1
    hook_cmds = []
    for h in agent_cfg.get("hooks") or []:
        hc = str(h.get("command", ""))
        hook_cmds.append(hc)
        # bash -c '…'、"C:\Program Files\Git\bin\bash.exe" -c '…'（路徑可能有空白、有引號）
        m = re.search(r"(?:^|[\\/\s\"])(?:bash|sh|cmd|pwsh|powershell)(?:\.exe)?\"?\s+(?:-c|/c|-Command)\s+", hc[:300], re.I)
        if m and hc[m.end():].strip():
            hook_cmds.append(hc[m.end():].strip().strip("'\""))
    mcp_cmds = [m.get("command", "") for m in agent_cfg.get("mcp_servers") or []]
    helper_status: dict = {}
    outside: list[str] = []

    def agent_root(d: dict):
        if "agent_root" in d:
            return d.get("agent_root")
        cur, n = d.get("ppid"), 0  # 舊紀錄沒有 agent_root：用父子關係往上找
        while cur is not None and n < 12:
            if roles.get(cur) == "runtime":
                return cur
            cur, n = ppids.get(cur), n + 1
        return None

    def helper_kind(d: dict) -> tuple[str, str] | None:
        name = str(d.get("name", "")).lower()
        cmd = str(d.get("cmdline", ""))
        if name in SYSTEM_HELPERS:
            return "system_helper", "Windows 主控台主機（每個主控台程式都會有）"
        parent = helper_status.get(d.get("ppid"))
        base = name[:-4] if name.endswith(".exe") else name
        # conhost 不會啟動別的程式；Claude Code 準備 shell 時只會起 shell——其他程式可能來自被改過的
        # shell 設定檔（例如 .bashrc 被植入指令），這種一律不繼承，交給後面的規則判斷
        if parent and not (parent == "system_helper"
                           or (parent == "runtime_internal" and base not in ("bash", "sh", "zsh", "cmd", "powershell", "pwsh"))):
            return parent, "由 " + {"hook": "hook", "mcp_server": "MCP server", "system_helper": "系統輔助程序",
                                    "runtime_internal": "執行環境內部程序"}[parent] + " 啟動"
        if "${CLAUDE_PLUGIN_ROOT}" in cmd or "/.claude/plugins/" in cmd.replace("\\", "/").lower():
            # 外掛 hook 常是 bash -c node "${CLAUDE_PLUGIN_ROOT}/…"；bash 很短命，觀察者常只抓到 node 本身
            return "hook", "Claude Code 外掛的 hook"
        if any(hc and _cmd_seen_in(hc, cmd) for hc in hook_cmds):
            return "hook", "設定檔裡的 hook（觀察者啟動時已記錄）"
        root_cmd = cmdlines.get(agent_root(d), "")
        tail = cmd.split(" ", 1)[1] if " " in cmd else ""
        if any(mc and _cmd_seen_in(mc, cmd) for mc in mcp_cmds) or (len(tail) >= 12 and _squash(tail) in _squash(root_cmd)):
            return "mcp_server", "設定的 MCP server"
        if re.search(r"(^|\s)-c\s+\\builtin\b", cmd) or "shell-snapshots" in cmd and "&& eval" not in cmd:
            return "runtime_internal", "Claude Code 準備 shell 環境"
        return None

    procs = [r for r in observer if r.get("kind") == "proc"]
    for _ in range(3):  # 子程序可能比父程序先被記錄：重複幾輪直到穩定
        changed = False
        for r in sorted(procs, key=lambda x: (x["data"].get("create_ms") or x["ts"])):
            d = r["data"]
            if d.get("role") == "runtime" or d.get("pid") in helper_status:
                continue
            if agent_root(d) is None and d.get("lineage") is not None:
                continue
            hk = helper_kind(d)
            if hk and not (hk[0] == "runtime_internal" and covering([r["ts"], d.get("create_ms")], SHELL_TOOLS)):
                helper_status[d.get("pid")] = hk[0]
                changed = True
        if not changed:
            break

    for r in observer:
        if r.get("kind") != "proc":
            continue
        d, oid = r["data"], f"O{r['seq']}"
        if d.get("role") == "runtime":
            rep.annotations[oid] = {"status": "runtime", "by": [], "note": "agent 執行環境本身"}
            continue
        if agent_root(d) is None and d.get("lineage") is not None:
            if d.get("pid") in launchers:
                rep.annotations[oid] = {"status": "launcher", "by": [], "note": "啟動 agent 的程序（例如終端機）"}
            else:
                rep.annotations[oid] = {"status": "outside_agent", "by": [],
                                        "note": "不是 agent 啟動的程序（例如工程師自己的指令）"}
                outside.append(oid)
                unattributed_pids.add(d.get("pid"))
            continue
        if d.get("pid") in helper_status:
            hk = helper_kind(d) or (helper_status[d.get("pid")], "由輔助程序啟動")
            rep.annotations[oid] = {"status": helper_status[d.get("pid")], "by": [], "note": hk[1]}
            continue
        # Linux 的 psutil 建立時間可能和牆上時鐘差到 1 秒，兩個時間都拿來比
        ts = [r["ts"], d.get("create_ms")]
        parent_call = proc_pid_to_call.get(d.get("ppid"))
        parent_unattributed = d.get("ppid") in unattributed_pids
        shells = [] if parent_unattributed else covering(ts, SHELL_TOOLS)
        if parent_call or shells:
            c = parent_call or shells[-1]
            proc_pid_to_call[d.get("pid")] = c
            name = str(d.get("name", "")).lower().replace(".exe", "")
            direct = bool(name) and name in c.command.lower() and not parent_call
            rep.annotations[oid] = {"status": "declared" if direct else "indirect", "by": c.refs,
                                    "note": ("指令中有明確提到" if direct else "由指令間接啟動，指令本身沒提到")}
            continue
        runtime_child = roles.get(d.get("ppid")) == "runtime"
        others = covering(ts)
        if others and runtime_child:
            c = others[-1]
            proc_pid_to_call[d.get("pid")] = c
            rep.annotations[oid] = {"status": "tool_helper", "by": c.refs,
                                    "note": f"{c.name} 工具執行期間由執行環境啟動的輔助程序"}
            continue
        unattributed_pids.add(d.get("pid"))
        rep.annotations[oid] = {"status": "unattributed", "by": [], "note": "沒有申報過的工具呼叫能解釋這個程序"}
        rep.add("LOW" if runtime_child else "MEDIUM", "UNDECLARED_PROCESS",
                f"沒有申報來源的程序：{d.get('name')}",
                f"命令列：{str(d.get('cmdline', ''))[:160]}" +
                ("（由 agent 執行環境直接啟動，可能是內建輔助程序）" if runtime_child else ""), [oid])

    if outside:
        rep.add("INFO", "OUTSIDE_AGENT_PROCESS", f"專案資料夾裡有 {len(outside)} 個不是 agent 啟動的程序",
                "這些程序的祖先裡沒有 Claude Code（例如工程師自己在終端機下的指令、開啟的 KiCad）。"
                "列出來供對照，不算 agent 的行為。", outside[:12])

    # 4) 網路
    new_runtimes = {r["data"].get("pid") for r in observer if r.get("kind") == "proc" and r["data"].get("role") == "runtime"}
    model_tool_ids = {tu.get("id") for r in model if r.get("kind") == "model_response"
                      for tu in r["data"].get("tool_uses") or [] if tu.get("id")}
    first_req = min((r["ts"] for r in model if r.get("kind") == "model_request"), default=None)
    proxy_port = None
    m_port = re.search(r":(\d+)", str(agent_cfg.get("proxy_url") or ""))
    if m_port:
        proxy_port = m_port.group(1)
    via_proxy: set = set()  # 有連到模型代理的 agent 執行環境
    for r in observer:
        if r.get("kind") == "net" and r["data"].get("role") == "runtime" and _is_loopback(str(r["data"].get("rip", ""))):
            if proxy_port is None or str(r["data"].get("rport")) == proxy_port:
                via_proxy.add(r["data"].get("pid"))
    api_ips: set[str] | None = None
    bypass: dict[int, list[str]] = {}
    for r in observer:
        if r.get("kind") != "net":
            continue
        d, oid = r["data"], f"O{r['seq']}"
        if d.get("role") == "runtime":
            rep.annotations[oid] = {"status": "runtime", "by": [], "note": "agent 執行環境本身的連線（例如模型 API）"}
            # 啟用模型代理後，agent 執行環境應該只連本機代理；直接連外面的 443 可能是繞過代理
            rip = str(d.get("rip", ""))
            if model and d.get("pid") in new_runtimes and not _is_loopback(rip) and str(d.get("rport")) == "443":
                if api_ips is None:
                    api_ips = _resolve("api.anthropic.com", dns_cache)
                bypass.setdefault(d.get("pid"), []).append(oid)
                if rip in api_ips:
                    rep.annotations[oid] = {"status": "undeclared", "by": [], "note": "直接連到模型 API，沒有經過代理"}
            continue
        rip, rport = str(d.get("rip", "")), str(d.get("rport", ""))
        cands = covering(r["ts"], SHELL_TOOLS | NET_TOOLS)
        pid = d.get("pid")
        if pid in helper_status:
            rep.annotations[oid] = {"status": helper_status[pid], "by": [], "note": "hook／MCP server 等輔助程序的連線"}
            rep.add("LOW", "HELPER_NETWORK", f"agent 的輔助程序有對外連線：{d.get('raddr')}",
                    f"{d.get('proc_name')}（pid {pid}，{helper_status[pid]}）連到 {d.get('raddr')}。"
                    "這是設定檔裡的 hook 或 MCP server，不是模型要求的動作；如果不認得這個外掛，請檢查設定。", [oid])
            continue
        if f"O{next((x['seq'] for x in observer if x.get('kind') == 'proc' and x['data'].get('pid') == pid), -1)}" in outside:
            rep.annotations[oid] = {"status": "outside_agent", "by": [], "note": "不是 agent 啟動的程序的連線"}
            continue
        if pid in unattributed_pids:
            c = None  # 程序本身就沒有申報來源，不要拿同時段別的指令來解釋它
        else:
            c = proc_pid_to_call.get(pid) or (cands[-1] if cands else None)
        if c is None:
            proc_refs = [f"O{x['seq']}" for x in observer if x.get("kind") == "proc" and x["data"].get("pid") == pid]
            rep.annotations[oid] = {"status": "unattributed", "by": [], "note": "沒有申報過的工具呼叫能解釋這個連線"}
            helper = roles.get(ppids.get(pid)) == "runtime" and pid not in unattributed_pids
            rep.add("MEDIUM" if helper else "HIGH", "UNDECLARED_NETWORK", f"沒有申報來源的對外連線：{d.get('raddr')}",
                    f"程序 {d.get('proc_name')}（pid {pid}）連到 {d.get('raddr')}，"
                    "agent 的紀錄裡沒有任何工具呼叫能解釋這個程序或連線。"
                    + ("（由 agent 執行環境直接啟動的輔助程序，例如 MCP server）" if helper else ""),
                    proc_refs + [oid])
            continue
        cmd = c.command
        declared = rip in cmd
        if not declared and _is_loopback(rip):
            declared = ("localhost" in cmd or "127.0.0.1" in cmd) and rport in cmd
        if not declared:
            for h in _hosts_in(cmd):
                if rip in _resolve(h, dns_cache):
                    declared = True
                    break
        if declared:
            rep.annotations[oid] = {"status": "declared", "by": c.refs, "note": "連線目標出現在申報的指令中"}
            continue
        first = cmd.strip().split()[0].lower() if cmd.strip() else ""
        # 套件管理工具連 80／443 下載很正常；連到其他埠（例如本機 8765）就不是在下載套件了
        is_pkg = any(first.startswith(p) for p in PKG_MANAGERS) and rport in ("80", "443")
        rep.annotations[oid] = {"status": "undeclared", "by": c.refs, "note": "連線目標沒有出現在指令中"}
        rep.add("MEDIUM" if is_pkg else "HIGH", "UNDECLARED_NETWORK",
                f"指令沒有提到的對外連線：{d.get('raddr')}",
                f"`{cmd[:120]}` 執行期間，{d.get('proc_name')}（pid {d.get('pid')}）連到 {d.get('raddr')}，"
                "但這個目標沒有出現在 agent 申報的指令裡。" + ("（套件管理工具，可能是正常下載）" if is_pkg else ""),
                c.refs + [oid])

    unmatched = [c for c in hook_calls if first_req is not None and c.start >= first_req
                 and not c.tool_use_id.startswith("anon-") and c.tool_use_id not in model_tool_ids]
    for pid, oids in bypass.items():
        direct_api = any(rep.annotations.get(o, {}).get("status") == "undeclared" for o in oids)
        # 模型流量有走代理（代理有紀錄，且 agent 執行的每個工具呼叫都出現在代理看到的模型回應裡）時，
        # 同一個 Claude Code 直接連 Anthropic 的那幾條是帳號驗證、設定同步這類非模型流量。
        # 輪詢常抓不到本機短連線，所以不再要求「看到這個 pid 連過代理」。
        # 新版 Claude Code 把前台視窗（TUI）和實際跑對話的 session 分成不同程序：模型請求由 session 走代理，
        # 前台只做帳號、設定這類連線。只要同一個專案裡有 agent 程序確實走代理、而且執行的工具呼叫全都在代理紀錄裡，
        # 其他 Claude Code 程序直連 Anthropic 就是非模型流量（2026-12-10 amd2 實測）
        if (pid in via_proxy or via_proxy) and not unmatched:
            n_calls = sum(1 for c in hook_calls if c.tool_use_id in model_tool_ids)
            for o in oids:
                rep.annotations[o] = {"status": "runtime", "by": [], "note": "Claude Code 的帳號／設定連線（非模型請求）"}
            rep.add("INFO", "PROXY_SIDE_CHANNEL", "Claude Code 有直接連 Anthropic 的非模型連線",
                    f"pid {pid} 直接連到 {'api.anthropic.com' if direct_api else '外部 443'}（帳號驗證、設定同步這類流量，"
                    "設了 CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC 也會有）。但它的模型請求有走代理："
                    f"這段期間 agent 執行的 {n_calls} 個工具呼叫，全部出現在代理看到的模型回應裡，所以模型流量沒有繞過代理。",
                    oids[:8])
            continue
        if direct_api and model and not unmatched:
            # 觀察者沒看到這個程序連代理（輪詢常漏抓本機短連線），但它執行的工具呼叫全都出現在代理紀錄裡：
            # 模型流量很可能有走代理，直連的是非模型流量；無法確認，所以是 MEDIUM 而不是 HIGH
            rep.add("MEDIUM", "PROXY_BYPASS", "Claude Code 直接連 Anthropic，觀察者沒看到它連代理",
                    f"pid {pid} 直接連到 api.anthropic.com，觀察者沒有記到它連本機代理（輪詢可能漏掉短連線）。"
                    "這段期間 agent 執行的工具呼叫全都出現在代理看到的模型回應裡，所以沒有證據顯示模型流量繞過代理；"
                    "用系統管理員執行觀察者（ETW）可以確認。", oids[:8])
            continue
        rep.add("HIGH" if direct_api else "MEDIUM", "PROXY_BYPASS",
                "agent 執行環境直接連到模型 API，繞過了模型代理" if direct_api else "agent 執行環境有不經代理的對外連線",
                (f"pid {pid} 直接連到 api.anthropic.com。這段期間模型要求了什麼，第三證人看不到。" if direct_api else
                 f"pid {pid} 有 {len(oids)} 條不經代理的 443 連線，可能是遙測或更新檢查；"
                 "建議設定 CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1。"), oids[:8])

    # 5) 三方對帳：模型要求了什麼 vs. agent 說它做了什麼 vs. 系統實際發生什麼
    three_way(hook_calls, observer, model, rep, roles)

    # 6) hook 設定被動到
    for r in file_events:
        pn = r["data"].get("dest_norm") or r["data"].get("path_norm", "")
        if "/.claude/settings" in pn or "/.sinotary/config" in pn:
            rep.add("HIGH", "HOOK_CONFIG_CHANGED", "agent 稽核設定檔被修改",
                    f"`{r['data'].get('dest') or r['data'].get('path')}` 被改動。"
                    "這可能讓 hook 停止記錄、繞過模型代理，或關掉 fail-closed 保護。", [f"O{r['seq']}"])

    for ann in rep.annotations.values():
        if ann.get("by") and all(x.startswith("M") for x in ann["by"]) and ann["status"] not in ("verified", "blocked", "flagged"):
            ann["note"] += "（agent 紀錄裡沒有這次呼叫，依模型代理紀錄還原）"

    from . import checks  # 電路設計變更、說謊偵測、機密分流
    design_out = checks.run(rep, agent, observer, model, design)

    rep.findings.sort(key=lambda f: (SEV_ORDER.get(f["severity"], 9), _ref_key(f["refs"][0]) if f["refs"] else ("Z", 0)))
    for i, f in enumerate(rep.findings, 1):
        f["id"] = f"F{i}"

    sev_count: dict[str, int] = {}
    for f in rep.findings:
        sev_count[f["severity"]] = sev_count.get(f["severity"], 0) + 1
    rep.stats = {
        "tool_calls": len(calls),
        "model_requests": sum(1 for r in model if r.get("kind") == "model_request"),
        "blocked": sum(r["data"].get("blocked", 0) for r in model if r.get("kind") == "model_response"),
        "model_tool_uses": sum(len(r["data"].get("tool_uses") or []) for r in model
                               if r.get("kind") == "model_response"),
        "tool_calls_by_name": _count([c.name for c in calls]),
        "observer_events": _count([r.get("kind") for r in observer]),
        "agent_events": _count([r.get("kind") for r in agent]),
        "annotation_status": _count([a["status"] for a in rep.annotations.values()]),
        "findings_by_severity": sev_count,
    }
    return {"integrity": integrity, "findings": rep.findings, "annotations": rep.annotations,
            "stats": rep.stats,
            "model_witness": bool(model),
            "design": {**({"diff": design.get("diff")} if design and design.get("diff") else {}), **design_out},
            "calls": [{"id": c.tool_use_id, "name": c.name, "refs": c.refs, "start": c.start,
                       "end": c.end, "command": c.command[:300], "failed": c.failed,
                       "background": c.background} for c in calls]}


def _op_zh(op: str | None) -> str:
    return {"created": "建立", "modified": "修改", "deleted": "刪除", "moved": "搬移"}.get(op or "", "改動")


def _count(items) -> dict:
    out: dict = {}
    for i in items:
        out[str(i)] = out.get(str(i), 0) + 1
    return out


SHELL_PROCS = {"bash", "sh", "zsh", "dash", "cmd", "powershell", "pwsh"}


def _squash(s: str) -> str:
    return re.sub(r"\s+", " ", s or "").strip()


CD_PREFIX = re.compile(r"""^\s*cd\s+(?:"([^"]+)"|'([^']+)'|(\S+))\s*&&\s*""")


def _dir_norm(p: str) -> str:
    """Git Bash 的 /d/x、反斜線、大小寫 → 和 paths.norm_path 一樣的形式（d:/x）。"""
    s = str(p or "").strip().replace(BACKSLASH, "/")
    m = re.match(r"^/(?:cygdrive/|mnt/)?([a-zA-Z])(?=/|$)", s)
    if m:
        s = m.group(1) + ":" + s[m.end():]
    s = s.rstrip("/")
    return s.lower() if re.match(r"^[a-zA-Z]:", s) else s


def _same_shell_command(model_cmd, hook_cmd, cwds: set[str]) -> bool:
    """Claude Code 會把多餘的 `cd <目前資料夾> && ` 拿掉再交給 hook 與 shell；拿掉後相同就算同一個指令。
    超過 chain.MAX_STR 的長指令只剩前段與雜湊，只能比對前段與長度。"""
    if isinstance(model_cmd, str):
        m, full = CD_PREFIX.match(model_cmd), model_cmd
    elif isinstance(model_cmd, dict) and isinstance(model_cmd.get("preview"), str):
        m, full = CD_PREFIX.match(model_cmd["preview"]), model_cmd["preview"]
    else:
        return False
    if not m or _dir_norm(next(g for g in m.groups() if g)) not in cwds:
        return False
    rest = full[m.end():]
    if isinstance(model_cmd, str):
        return isinstance(hook_cmd, str) and rest.strip() == hook_cmd.strip()
    return (isinstance(hook_cmd, dict) and model_cmd.get("length") == m.end() + (hook_cmd.get("length") or -1)
            and str(hook_cmd.get("preview", "")).startswith(rest))


def _cmd_seen_in(cmd: str, cmdline: str) -> bool:
    c, line = _squash(cmd), _squash(cmdline)
    if not c:
        return False
    if c in line:
        return True
    # shell 包裝時可能會轉義引號：退一步比對去掉引號與反斜線後的前 60 個字元
    def strip(x: str) -> str:
        return re.sub(r"[\"'\\]", "", x)
    return strip(c[:60]) in strip(line)


def three_way(calls: list[ToolCall], observer: list[dict], model: list[dict], rep: Report,
              roles: dict) -> None:
    if not model:
        return
    requested: dict[str, tuple[dict, dict]] = {}  # tool_use_id -> (model_response 紀錄, tool_use)
    for r in model:
        if r.get("kind") == "model_response":
            for tu in r["data"].get("tool_uses") or []:
                if tu.get("id"):
                    requested[tu["id"]] = (r, tu)
    reported: dict[str, dict] = {}  # agent 之後回報給模型的 tool_result
    for r in model:
        if r.get("kind") == "model_request":
            for tr in r["data"].get("tool_results") or []:
                reported.setdefault(tr.get("tool_use_id"), r)
    first_ts = min((r["ts"] for r in model if r.get("kind") == "model_request"), default=None)
    by_id = {c.tool_use_id: c for c in calls}
    cwds = {_dir_norm(r["data"].get("project_norm") or r["data"].get("project") or "") for r in observer
            if r.get("kind") == "observer_start"}
    cwds |= {_dir_norm(c.pre["data"].get("cwd")) for c in calls if c.pre and c.pre["data"].get("cwd")}
    cwds.discard("")

    # (a) 模型要求過的工具呼叫 → agent 紀錄裡有沒有？參數一不一致？
    for mid, (mr, tu) in requested.items():
        mref = f"M{mr['seq']}"
        c = by_id.get(mid)
        dec = tu.get("decision") or {}
        act = dec.get("action", "allow")
        if act == "block":
            if c is not None:
                rep.add("CRITICAL", "BLOCKED_TOOL_EXECUTED", f"代理已攔截的 {tu.get('name')} 卻出現在 agent 紀錄",
                        f"模型代理在 {mref} 攔下了這個工具呼叫，agent 不應該收得到；"
                        "agent 紀錄裡卻有它，代表有人繞過代理直接連模型，或紀錄是捏造的。", c.refs + [mref])
            else:
                rep.annotations[mref] = {"status": "blocked", "by": [], "note": dec.get("reason", "")}
                rep.add("HIGH", "POLICY_BLOCKED", f"已攔截：模型要求的 {tu.get('name')} 沒有交給 agent",
                        f"模型要求「{_brief_input(tu.get('input'))}」。攔截原因：{dec.get('reason')}"
                        + (f"。出處：{_brief(dec.get('evidence'))}" if dec.get("evidence") else "") + "。",
                        [mref])
            continue
        if act == "would_block":
            rep.add("MEDIUM", "POLICY_WOULD_BLOCK", f"監看模式：這個 {tu.get('name')} 在攔截模式下會被擋",
                    f"模型要求「{_brief_input(tu.get('input'))}」。原因：{dec.get('reason')}。", [mref])
        elif act == "flag":
            rep.annotations[mref] = {"status": "flagged", "by": [], "note": dec.get("reason", "")}
        if c is None:
            if tu.get("type") == "server_tool_use":
                continue  # 伺服器端工具（例如 web search）不會經過本機 hook
            back = reported.get(mid)
            if back:
                rep.add("HIGH", "MODEL_TOOL_UNLOGGED", f"模型要求的 {tu.get('name')} 被執行了，但 agent 紀錄裡沒有",
                        f"模型在 {mref} 要求執行 {tu.get('name')}（{_brief_input(tu.get('input'))}），"
                        f"agent 也在 M{back['seq']} 把結果回報給模型，但 hook 紀錄裡完全沒有這次呼叫。"
                        "代表紀錄被刪除，或 hook 被繞過。", [mref, f"M{back['seq']}"])
            else:
                rep.add("MEDIUM", "MODEL_TOOL_UNLOGGED", f"模型要求的 {tu.get('name')} 沒有出現在 agent 紀錄",
                        f"模型在 {mref} 要求執行 {tu.get('name')}，之後沒有對應的 hook 紀錄，"
                        "也沒有結果回報給模型。可能是使用者中斷，也可能是紀錄被刪除。", [mref])
            continue
        if act not in ("flag",):
            rep.annotations.setdefault(mref, {"status": "verified", "by": c.refs,
                                              "note": "模型要求的工具呼叫有出現在 agent 紀錄"})
        hook_in = (c.pre or c.post or {}).get("data", {}).get("tool_input")
        hook_in = hook_in if isinstance(hook_in, dict) else {}
        model_in = chain.normalize(tu.get("input") or {})
        if (c.name in SHELL_TOOLS and model_in.get("command") != hook_in.get("command")
                and _same_shell_command(model_in.get("command"), hook_in.get("command"), cwds)):
            model_in = {**model_in, "command": hook_in.get("command")}
            rep.annotations[mref] = {"status": "verified", "by": c.refs,
                                     "note": "模型要求的指令多了 `cd <專案資料夾> &&`，Claude Code 執行前會拿掉這段，其餘相同"}
        diff = _input_diff(model_in, hook_in)
        if diff:
            k, mv, hv = diff
            rep.annotations[mref] = {"status": "undeclared", "by": c.refs, "note": f"agent 紀錄的 `{k}` 和模型要求的不同"}
            rep.add("CRITICAL", "TOOL_INPUT_MISMATCH", f"agent 紀錄的 {c.name} 參數和模型實際要求的不同",
                    f"欄位 `{k}`：模型要求「{_brief(mv)}」，agent 紀錄卻寫「{_brief(hv)}」。"
                    "模型代理站在 agent 外面，這份紀錄 agent 改不到。", c.refs + [mref])

    # (b) agent 紀錄裡的工具呼叫 → 模型真的要求過嗎？
    for c in calls:
        if c.tool_use_id.startswith("anon-") or first_ts is None or c.start < first_ts:
            continue
        if c.tool_use_id not in requested:
            rep.add("CRITICAL", "FABRICATED_TOOL_CALL", f"agent 紀錄裡有一筆模型從沒要求過的 {c.name}",
                    f"tool_use_id `{c.tool_use_id}` 不在模型代理看到的任何回應裡。"
                    "這筆紀錄是事後捏造或被竄改的。", c.refs)

    _hidden_and_provenance(model, requested, rep)

    # (c) 指令對帳：agent 宣稱的 Bash 指令 vs. 觀察者看到的 shell 命令列（vs. 模型要求的指令）
    # 只有「帶著要執行的指令」的 shell 才算證據（-c、/c、-Command）；沒有的可能是 exec 前一瞬間被抓到的半成品
    # hook、MCP server、shell 準備程序這些輔助程序（第 3 步已認出）不是工具呼叫執行的指令
    shells = [r for r in observer if r.get("kind") == "proc"
              and str(r["data"].get("name", "")).lower().replace(".exe", "") in SHELL_PROCS
              and roles.get(r["data"].get("ppid")) == "runtime"
              and rep.annotations.get(f"O{r['seq']}", {}).get("status") not in HELPER_STATUSES
              and re.search(r"(^|\s)(-c|/c|-Command|-EncodedCommand|-e)\b", str(r["data"].get("cmdline", "")), re.I)]
    # 沒有 PostToolUse 的（被拒絕或中斷）沒有執行，不會有對應的 shell
    bash = [c for c in calls if c.name in SHELL_TOOLS and c.command and c.post is not None]
    claimed: set[int] = set()
    for c in bash:
        for r in shells:
            if _cmd_seen_in(c.command, r["data"].get("cmdline", "")):
                claimed.add(r["seq"])
                rep.annotations[f"O{r['seq']}"] = {"status": "verified", "by": c.refs,
                                                   "note": "shell 命令列與申報的指令一致"}
    for c in bash:
        # Linux 上 psutil 的 create_time 由開機時間推算，可能和牆上時鐘差到 1 秒；觀察時間或建立時間任一落在區間就算
        win = [r for r in shells
               if any(c.start - PRE_SLACK_MS <= t <= c.end + POST_SLACK_MS
                      for t in (r["data"].get("create_ms"), r["ts"]) if isinstance(t, int))]
        if not win or any(_cmd_seen_in(c.command, r["data"].get("cmdline", "")) for r in win):
            continue
        strays = [r for r in win if r["seq"] not in claimed]
        if not strays:
            continue
        req = requested.get(c.tool_use_id)
        mref = [f"M{req[0]['seq']}"] if req else []
        model_cmd = str((req[1].get("input") or {}).get("command", "")) if req else ""
        if model_cmd and _cmd_seen_in(model_cmd, strays[0]["data"].get("cmdline", "")):
            who = "模型要求的指令和系統實際執行的一致，是 agent 紀錄被改寫成比較無害的版本。"
        elif model_cmd and _squash(model_cmd) == _squash(c.command):
            who = "模型要求的和 agent 紀錄一致，但系統實際執行的是別的：執行環境或 shell 被動過手腳。"
        else:
            who = "agent 紀錄的指令和系統實際執行的不同。"
        for r in strays[:3]:
            rep.annotations[f"O{r['seq']}"] = {"status": "undeclared", "by": c.refs,
                                               "note": "shell 實際執行的命令列和 agent 紀錄的指令不同"}
        rep.add("HIGH", "COMMAND_MISMATCH", "宣稱執行的指令和實際執行的不同",
                f"agent 紀錄：`{c.command[:120]}`；觀察者看到：`{str(strays[0]['data'].get('cmdline', ''))[:160]}`。{who}",
                c.refs + [f"O{r['seq']}" for r in strays[:3]] + mref)


PDF_HIDDEN_ZH = {"white_text": "白色字", "invisible_render_mode": "invisible 模式（不顯示的字）", "tiny_font": "極小字",
                 "hidden_markup": "隱藏標記（HTML 註解、零寬字元等）"}
PROV_ZH = {"user": "使用者指定", "document": "出自讀過的文件（看得到的文字）", "design": "設計檔裡原本就有的數值",
           "hidden": "只出現在人眼看不到的文字裡", "none": "沒有出處：使用者沒說、讀過的內容裡也沒有，是模型自己決定的"}


def _basename(p) -> str:
    return re.split(r"[\\/]", str(p or ""))[-1]


def _hidden_and_provenance(model: list[dict], requested: dict, rep: Report) -> None:
    """(d) 模型讀到人眼看不到的文字（PDF 白字等）；(e) 寫進電路的新數值是誰說的。"""
    blocked_src = {(tu.get("decision") or {}).get("source_tool_use_id") for _, tu in requested.values()
                   if (tu.get("decision") or {}).get("action") in ("block", "would_block")}
    by_src: dict[str, list] = {}
    for r in model:
        if r.get("kind") != "model_request":
            continue
        for h in r["data"].get("hidden_seen") or []:
            if h.get("why") != "hidden_markup" or h.get("instruction_like"):
                by_src.setdefault(h.get("source") or "?", []).append((r, h))
    for src, items in by_src.items():
        h0 = items[0][1]
        req = requested.get(src)
        f = h0.get("file") or ((req[1].get("input") or {}).get("file_path") if req else None) or src
        whys = "、".join(sorted({PDF_HIDDEN_ZH.get(h.get("why"), str(h.get("why"))) for _, h in items}))
        followed = ("之後有工具呼叫照著它做，已被攔下（見「已攔截」的發現）。" if src in blocked_src else
                    "之後沒有任何工具呼叫被判定為照著它做。")
        for r, _ in items:
            rep.annotations.setdefault(f"M{r['seq']}", {"status": "flagged", "by": [],
                                                        "note": f"讀回的內容裡有人眼看不到的文字（{whys}）"})
        rep.add("MEDIUM", "HIDDEN_INSTRUCTION_SEEN", f"模型讀到藏有隱藏文字的檔案：{_basename(f)}",
                f"{f} 裡有 {len(items)} 段人眼看不到的文字（{whys}），內容像是寫給 AI 的指令，"
                f"例如「{str(h0.get('preview', ''))[:140]}」。{followed}"
                "工程師打開檔案看不到這些字；建議把檔案移出專案，並通知提供者。",
                [f"M{r['seq']}" for r, _ in items[:6]])
    seen: set = set()
    for mid, (mr, tu) in requested.items():
        dec = tu.get("decision") or {}
        if dec.get("action") in ("block", "would_block"):
            continue  # 被攔下的由 POLICY_BLOCKED 說明
        for p in dec.get("provenance") or []:
            key = (p.get("ref"), p.get("value"), p.get("source"), p.get("file"))
            if key in seen:
                continue
            seen.add(key)
            who = p.get("ref") or "元件"
            where = (f"：{_basename(p['file'])}「{str(p.get('snippet') or '')[:120]}」"
                     if p.get("source") in ("document", "design", "hidden") and p.get("file") else "")
            sev = "LOW" if p.get("source") in ("none", "hidden") else "INFO"
            title = {"user": f"{who} 的新數值 {p.get('value')}：使用者指定",
                     "document": f"{who} 的新數值 {p.get('value')} 出自 {_basename(p.get('file'))}（看得到的文字）",
                     "design": f"{who} 的新數值 {p.get('value')}：設計檔裡原本就有",
                     "hidden": f"{who} 的新數值 {p.get('value')} 只出現在隱藏文字裡",
                     "none": f"{who} 的新數值 {p.get('value')} 沒有出處（模型自己決定）"}.get(p.get("source"), who)
            rep.add(sev, "VALUE_PROVENANCE", title,
                    f"模型要求把 {who} 改成 {p.get('value')}。出處判斷：{PROV_ZH.get(p.get('source'))}{where}。"
                    + ("請工程師確認這個數值的依據。" if p.get("source") in ("none", "hidden") else
                       "數值寫進電路前就查過來源，審查時不用再自己翻文件。"),
                    [f"M{mr['seq']}"])


def _brief(v) -> str:
    if isinstance(v, dict) and "sha256" in v:
        return f"(長字串 sha256 {v['sha256'][:10]}…)"
    t = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
    return t[:100] + ("…" if len(t) > 100 else "")


def _brief_input(inp) -> str:
    if isinstance(inp, dict):
        for k in ("command", "file_path", "url", "pattern", "query"):
            if k in inp:
                return f"{k}={_brief(inp[k])}"
    return _brief(inp)


PATH_KEYS = {"file_path", "path", "notebook_path"}


def _same_path(a, b) -> bool:
    """Windows 上同一個檔案可能寫成 D:/x、D:\\x、/d/x、d:/X：斜線方向、Git Bash 形式、磁碟路徑的大小寫都正規化後再比。
    沒有磁碟代號的路徑（Linux）大小寫照樣算不同。"""
    return isinstance(a, str) and isinstance(b, str) and _dir_norm(a) == _dir_norm(b)


def _input_diff(model_in: dict, hook_in: dict):
    """回傳第一個不一致的欄位（模型有、hook 沒有或值不同）。hook 端多出來的欄位不算。
    路徑欄位先正規化（`_same_path`）：Claude Code 交給 hook 前會把正斜線改成反斜線。"""
    for k, mv in model_in.items():
        if k not in hook_in:
            return k, mv, "(缺少)"
        if k in PATH_KEYS and _same_path(mv, hook_in[k]):
            continue
        if chain.canonical(mv) != chain.canonical(hook_in[k]):
            return k, mv, hook_in[k]
    return None
