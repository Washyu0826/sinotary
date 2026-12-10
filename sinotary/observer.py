"""系統觀察者：證人二。

在 agent 之外獨立記錄實際發生的事：
- 檔案：專案資料夾的新增／修改／刪除／搬移（watchdog；Windows 底層是 ReadDirectoryChangesW），小檔案附 SHA-256
- 程序：agent 相關的新程序（psutil 輪詢；Claude Code 本身與它的子孫程序、或 cwd 在專案內的程序）
- 網路：上述程序的對外連線
- 見證：每當 agent 自述紀錄（.sinotary/agent.jsonl）變動，就把它當下的 head 記進自己的鏈
- 簽章：定期用 Ed25519 對自己的鏈 head 簽章（checkpoint）

已知限制（請寫進邊界說明）：輪詢有間隔，壽命極短的程序或連線可能漏掉；
檔案「讀取」看不到（需要 Sysmon/ETW 才看得到）。
"""
from __future__ import annotations

import hashlib
import base64
import json
import os
import platform
import signal
import socket
import sys
import threading
import time
from pathlib import Path

import psutil
from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer as WatchdogObserver

from . import chain, signer
from .paths import agent_log_path, heartbeat_path, model_log_path, norm_path, observer_log_path, rel_to

IGNORE_PARTS = {".git", "__pycache__", "node_modules", ".venv", "venv"}
HASH_LIMIT = 5 * 1024 * 1024
RUNTIME_NAMES = ("claude",)  # claude / claude.exe
RUNTIME_CMD_HINTS = ("@anthropic-ai/claude-code", "fake_claude_session")


def _sha256_file(path: str) -> str | None:
    try:
        if os.path.getsize(path) > HASH_LIMIT:
            return None
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for block in iter(lambda: f.read(65536), b""):
                h.update(block)
        return h.hexdigest()
    except OSError:
        return None


class _FileHandler(FileSystemEventHandler):
    def __init__(self, obs: "Observer"):
        self.obs = obs

    def on_any_event(self, event: FileSystemEvent) -> None:
        try:
            self.obs.on_file_event(event)
        except Exception as e:  # 觀察者不能因為單一事件掛掉
            self.obs.log_error("file_event", e)


def _ppid_map() -> dict[int, int]:
    """全機的 pid → ppid 對照表，一次取完。

    Windows 上 psutil 的 Process.ppid() 每呼叫一次就掃描整台電腦的程序（500 個程序逐一呼叫要 15 秒），
    所以一輪只取一次。
    """
    try:
        from psutil import _pswindows  # type: ignore[attr-defined]
        return dict(_pswindows.cext.ppid_map())
    except Exception:
        out = {}
        for p in psutil.process_iter(["ppid"]):
            try:
                out[p.pid] = p.info["ppid"]
            except Exception:
                pass
        return out


def agent_config(project_dir: str) -> dict:
    """Claude Code 這次會用到的設定：hook 指令、MCP server 指令、模型代理位址。

    觀察者把它簽進紀錄：對帳時用來辨認「執行環境自己啟動的程序」（hook、MCP server），
    也留下證據——如果 SiNotary 的 hook 被拿掉，這裡看得到。
    """
    home = Path.home() / ".claude"
    proj = Path(project_dir) / ".claude"
    sources = {"user": home / "settings.json", "project": proj / "settings.json",
               "project_local": proj / "settings.local.json"}
    hooks, mcp, base_url = [], [], None
    for scope, f in sources.items():
        try:
            cfg = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        for ev, groups in (cfg.get("hooks") or {}).items():
            for g in groups if isinstance(groups, list) else []:
                for h in g.get("hooks") or []:
                    if isinstance(h, dict) and h.get("command"):
                        cmd = " ".join([str(h["command"])] + [str(a) for a in h.get("args") or []])
                        hooks.append({"scope": scope, "event": ev, "command": cmd[:600]})
        env = cfg.get("env") or {}
        if isinstance(env, dict) and env.get("ANTHROPIC_BASE_URL"):
            base_url = env["ANTHROPIC_BASE_URL"]
        for name, srv in (cfg.get("mcpServers") or {}).items():
            if isinstance(srv, dict) and srv.get("command"):
                mcp.append({"scope": scope, "name": name,
                            "command": " ".join([str(srv["command"])] + [str(a) for a in srv.get("args") or []])[:600]})
    try:
        cfg = json.loads((Path(project_dir) / ".mcp.json").read_text(encoding="utf-8"))
        for name, srv in (cfg.get("mcpServers") or {}).items():
            if isinstance(srv, dict) and srv.get("command"):
                mcp.append({"scope": "project_mcp", "name": name,
                            "command": " ".join([str(srv["command"])] + [str(a) for a in srv.get("args") or []])[:600]})
    except (OSError, ValueError):
        pass
    return {"hooks": hooks, "mcp_servers": mcp, "proxy_url": base_url,
            "sinotary_hooks": sum(1 for h in hooks if "sinotary" in h["command"].lower())}


class Observer:
    def __init__(self, project_dir: str, proc_interval: float = 0.1, net_interval: float = 0.25,
                 checkpoint_every: float = 5.0, extra_watch: list[str] | None = None, backend: str = "auto",
                 anchor_every: float = 600.0, tsa_url: str | None = None):
        self.project_dir = os.path.abspath(project_dir)
        self.project_norm = norm_path(self.project_dir)
        self.log = observer_log_path(self.project_dir)
        self.agent_log = agent_log_path(self.project_dir)
        self.agent_log_norm = norm_path(self.agent_log)
        self.hb = heartbeat_path(self.project_dir)
        self.model_log = model_log_path(self.project_dir)
        self.last_model_head: tuple[int, str] | None = None
        self.last_model_size = 0
        self.signer = signer.load()
        self.pub = self.signer.public_b64()
        self.proc_interval, self.net_interval = proc_interval, net_interval
        self.checkpoint_every = checkpoint_every
        self.extra_watch = [os.path.abspath(p) for p in (extra_watch or [])]
        self.stop_evt = threading.Event()
        self.self_pid = os.getpid()
        self.known_pids: set[int] = set()
        self.tracked: dict[int, str] = {}  # pid -> 角色（runtime / child / project_cwd）
        self.parent_of: dict[int, int | None] = {}  # 記過的父子關係（父程序結束後還能追祖先）
        self.names: dict[int, str | None] = {}
        self.roots: dict[int, int] = {}  # pid -> 所屬 agent（Claude Code 主程序）的 pid
        self.track_ct: dict[int, int | None] = {}  # pid -> 建立時間（ms）；用來認出 pid 被別的程序重複使用
        self.seen_conns: set[tuple] = set()
        self.last_file: dict[str, tuple[str | None, float]] = {}
        self.last_agent_head: tuple[int, str] | None = None
        self.last_agent_size = 0
        self.events_since_cp = 0
        self.lock = threading.Lock()
        self.pid_lock = threading.Lock()
        self.backend_req = backend
        self.backend = "poll"
        self.backend_note = ""
        self.etw = None
        self.anchor_every = anchor_every
        self.tsa_url = tsa_url if tsa_url is not None else os.environ.get("AW_TSA_URL", "https://freetsa.org/tsr")
        self.last_anchor = 0.0
        self.anchor_threads: list[threading.Thread] = []

    # ---------- 記錄 ----------
    def emit(self, kind: str, data: dict) -> dict:
        rec = chain.append(self.log, kind, data)
        with self.lock:
            self.events_since_cp += 1
        return rec

    def log_error(self, where: str, e: Exception) -> None:
        try:
            self.emit("observer_error", {"where": where, "error": repr(e)[:500]})
        except Exception:
            pass

    def checkpoint(self, final: bool = False) -> str:
        seq, h = chain.head(self.log)
        msg = f"{seq}:{h}"
        self.emit("checkpoint", {"signed_seq": seq, "signed_hash": h, "message": msg,
                                 "sig": self.signer.sign(msg), "alg": self.signer.alg,
                                 "pubkey": self.pub, "final": final})
        with self.lock:
            self.events_since_cp = 0
        return msg

    # ---------- 外部錨定（RFC 3161）----------
    def anchor(self, msg: str) -> None:
        if not self.tsa_url or self.tsa_url.lower() == "off":
            return
        from . import anchor as anchor_mod
        seq, h = msg.split(":", 1)
        try:
            tsr = anchor_mod.request_timestamp(anchor_mod.anchor_message(msg), self.tsa_url)
            info = anchor_mod.verify_response(tsr, anchor_mod.anchor_message(msg))
            self.emit("anchor", {"message": msg, "signed_seq": int(seq), "signed_hash": h, "tsa_url": self.tsa_url,
                                 "tsr_b64": base64.b64encode(tsr).decode(), "gen_time": info["gen_time"],
                                 "tsa_subject": info["tsa_subject"], "tsa_cert_sha256": info["tsa_cert_sha256"]})
        except Exception as e:  # 外部服務失敗不影響本地紀錄
            self.emit("anchor_error", {"message": msg, "tsa_url": self.tsa_url, "error": repr(e)[:300]})

    def anchor_async(self, msg: str) -> None:
        self.last_anchor = time.time()
        t = threading.Thread(target=self.anchor, args=(msg,), daemon=True)
        t.start()
        self.anchor_threads.append(t)

    # ---------- 檔案 ----------
    def _ignored(self, path: str) -> bool:
        parts = set(Path(path).parts)
        if parts & IGNORE_PARTS:
            return True
        if path.endswith(".lock") or path.endswith("~"):
            return True
        return False

    def on_file_event(self, event: FileSystemEvent) -> None:
        src = os.fsdecode(event.src_path)
        if event.event_type in ("opened", "closed", "closed_no_write"):
            return  # 只看會改變內容的事件；讀取檔案也會觸發 opened，忽略以免自我觸發
        if norm_path(src) == self.agent_log_norm or (event.event_type == "moved" and norm_path(os.fsdecode(event.dest_path)) == self.agent_log_norm):
            self.witness_agent_log(event.event_type)
            return
        if self._ignored(src):
            return
        if event.is_directory and event.event_type == "modified":
            return
        path_for_hash = os.fsdecode(event.dest_path) if event.event_type == "moved" else src
        digest = None if event.is_directory or event.event_type == "deleted" else _sha256_file(path_for_hash)
        key = norm_path(path_for_hash) + ":" + event.event_type
        now = time.time()
        prev = self.last_file.get(key)
        if prev and prev[0] == digest and now - prev[1] < 1.0:
            return  # 同一次寫入的重複通知
        self.last_file[key] = (digest, now)
        data = {
            "op": event.event_type,
            "path": rel_to(src, self.project_dir),
            "path_norm": norm_path(src),
            "is_dir": bool(event.is_directory),
            "sha256": digest,
        }
        if event.event_type == "moved":
            data["dest"] = rel_to(os.fsdecode(event.dest_path), self.project_dir)
            data["dest_norm"] = norm_path(os.fsdecode(event.dest_path))
        try:
            data["size"] = os.path.getsize(path_for_hash)
        except OSError:
            pass
        self.emit("file", data)

    def witness_agent_log(self, op: str = "modified") -> None:
        """把 agent 自述紀錄目前的狀態記進觀察者的鏈（第二證人替第一證人公證）。"""
        try:
            size = self.agent_log.stat().st_size if self.agent_log.exists() else 0
        except OSError:
            size = 0
        h = chain.head(self.agent_log)
        shrunk = size < self.last_agent_size
        if h == self.last_agent_head and not shrunk and op != "deleted":
            return
        self.emit("agent_log_head", {"seq": h[0], "hash": h[1], "size": size, "op": op,
                                     "shrunk": shrunk, "prev_size": self.last_agent_size})
        self.last_agent_head, self.last_agent_size = h, size

    def commit_design(self, key: str, reason: str, eco_id: str | None = None) -> None:
        """把某份設計快照的 ZK 承諾（Poseidon Merkle 根）寫進簽章鏈。之後的零知識證明就是對這些根做的。"""
        try:
            from . import zkcommit
            from .paths import project_state_dir
            c = zkcommit.commit_snapshot(project_state_dir(self.project_dir), key)
            if c:
                self.emit("design_commit", {"key": key, "root": c["root"], "n_slots": c["n_slots"],
                                            "reason": reason, "eco_id": eco_id,
                                            "scheme": c.get("scheme") or "poseidon-merkle-512/salted-sha256-leaves"})
        except Exception as e:
            self.log_error("commit_design", e)

    def witness_eco(self, final: bool = False) -> None:
        """有新的 AI 變更單 → 為它開工前的快照做承諾；結束時再為最後的狀態做一次。"""
        from . import eco, schdiff
        from .paths import project_state_dir
        st = project_state_dir(self.project_dir)
        cur = eco.current(st)
        if cur and cur.get("id") != getattr(self, "_last_eco", None) and cur.get("snapshot"):
            self._last_eco = cur.get("id")
            self.commit_design(cur["snapshot"], "eco_issued", cur.get("id"))
        if final:
            snap = schdiff.snapshot(self.project_dir, st)
            if snap:
                self.emit("design_snapshot", {"key": snap["key"], "files": snap["files"], "final": True})
                self.commit_design(snap["key"], "stop", (cur or {}).get("id"))

    def witness_model_log(self) -> None:
        """第三證人（模型代理）的紀錄 head 也由觀察者公證：任何一方事後改寫都會和另一方對不上。"""
        try:
            size = self.model_log.stat().st_size if self.model_log.exists() else 0
        except OSError:
            size = 0
        h = chain.head(self.model_log)
        shrunk = size < self.last_model_size
        if h == self.last_model_head and not shrunk:
            return
        self.emit("model_log_head", {"seq": h[0], "hash": h[1], "size": size, "shrunk": shrunk,
                                     "prev_size": self.last_model_size})
        self.last_model_head, self.last_model_size = h, size

    # ---------- 程序 ----------
    def _proc_info(self, p: psutil.Process, ppid: int | None = None) -> dict:
        info = {"pid": p.pid}
        attrs = ("ppid", "name", "exe", "cmdline", "cwd", "create_time", "username")
        if ppid is not None:
            info["ppid"] = ppid
            attrs = attrs[1:]
        with p.oneshot():
            for attr in attrs:
                try:
                    v = getattr(p, attr)()
                    if attr == "create_time":
                        info["create_ms"] = int(v * 1000)
                    elif attr == "cmdline":
                        info["cmdline"] = " ".join(v)[:2000]
                    else:
                        info[attr] = v
                except (psutil.AccessDenied, psutil.ZombieProcess, OSError):
                    pass
        return info

    def _lineage(self, ppid, max_depth: int = 12, cached_only: bool = False) -> list[dict]:
        """往上追祖先程序。父程序已經結束時，退回用觀察者自己記過的父子關係。

        cached_only：只用已知的父子關係（快，給「每個新程序都要判斷一次」的地方用）。
        """
        out: list[dict] = []
        cur, seen = ppid, set()
        while isinstance(cur, int) and cur > 4 and cur not in seen and len(out) < max_depth:
            seen.add(cur)
            name, nxt = self.names.get(cur), self.parent_of.get(cur)
            if not cached_only and (name is None or nxt is None):
                try:
                    p = psutil.Process(cur)
                    name = name or p.name()
                    if nxt is None:
                        nxt = p.ppid()
                    self.names.setdefault(cur, name)
                    self.parent_of.setdefault(cur, nxt)
                except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                    pass
            out.append({"pid": cur, "name": name})
            if cached_only and nxt is None:
                break
            cur = nxt
        return out

    def _same_proc(self, pid: int, p: "psutil.Process | None" = None) -> bool | None:
        """目前用這個 pid 的程序，還是我們追蹤的那一個嗎？

        Windows 很快就重複使用 pid：agent 的短命 bash／conhost 結束後，同一個 pid 可能立刻被
        Chrome、別的終端機用掉；只看 pid 會把那些程序和連線算成 agent 的。
        回傳 True／False；程序已結束或讀不到建立時間時回傳 None（無法判斷）。
        """
        ct = self.track_ct.get(pid)
        if ct is None:
            return None
        try:
            live = int((p or psutil.Process(pid)).create_time() * 1000)
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            return None
        return abs(live - ct) <= 1500

    def _forget(self, pid: int) -> None:
        """pid 已經換成別的程序：不再追蹤，並讓新的程序重新分類。"""
        self.tracked.pop(pid, None)
        self.track_ct.pop(pid, None)
        self.names.pop(pid, None)
        self.parent_of.pop(pid, None)
        with self.pid_lock:
            self.known_pids.discard(pid)

    def _parent_ok(self, ppid, info: dict) -> bool:
        """ppid 指向的真的是我們追蹤的那個父程序（不是剛好重用了同一個 pid 的別的程序）。"""
        if not isinstance(ppid, int):
            return False
        ct, child_ct = self.track_ct.get(ppid), info.get("create_ms")
        if ct is not None and child_ct is not None and ct > child_ct + 1500:
            return False  # 「父程序」比子程序還晚建立：pid 被重用了
        same = self._same_proc(ppid)
        if same is False:
            self._forget(ppid)
            return False
        pname = info.get("parent_name")
        known = self.names.get(ppid)
        if pname and known and str(pname).lower() != str(known).lower():
            return False  # 現在用這個 pid 的程序名字不一樣
        return True

    def _agent_root(self, pid: int, role: str, lineage: list[dict]) -> int | None:
        """這個程序屬於哪一個 agent（Claude Code）：最近的 runtime 祖先；自己就是 runtime 而且上面沒有，就是自己。"""
        for a in lineage:
            if self.tracked.get(a["pid"]) == "runtime":
                return self.roots.get(a["pid"], a["pid"])
        return pid if role == "runtime" else None

    def _classify(self, info: dict) -> str | None:
        pid, ppid = info["pid"], info.get("ppid")
        if pid == self.self_pid or ppid == self.self_pid:
            return None
        text = (str(info.get("name", "")) + " " + str(info.get("cmdline", ""))).lower()
        name0 = str(info.get("name", "")).lower()
        own_exe = name0 in ("sinotary", "sinotary.exe", "sn", "sn.exe") and any(f" {x}" in text for x in ("observe", "proxy", "service", "bundle"))
        if "sinotary.hook" in text or "sinotary.cli" in text or own_exe:
            return None  # 我們自己的 hook／CLI 程序，不算 agent 行為
        if "kicad-cli" in name0 and "design_snapshots" in text.replace("\\", "/"):
            return None  # hook 開變更單時，對「觀察者資料夾裡的快照」算 netlist；不是 agent 行為
        name = str(info.get("name", "")).lower()
        cmd = str(info.get("cmdline", "")).lower()
        if name.startswith(RUNTIME_NAMES) or any(h in cmd for h in RUNTIME_CMD_HINTS):
            # 只認「在這個專案裡工作」的 agent：同一台電腦上別的專案的 Claude Code session 不算
            rcwd = info.get("cwd")
            if rcwd is None or self._in_project(rcwd):
                return "runtime"
            return None
        if ppid in self.tracked:
            if self._parent_ok(ppid, info):
                return "child"
        elif self.roots and isinstance(ppid, int) and ppid in self.parent_of and self._parent_name_matches(ppid, info) \
                and any(a["pid"] in self.tracked for a in self._lineage(ppid, max_depth=6, cached_only=True)):
            return "child"
        cwd = info.get("cwd")
        if cwd and self._in_project(cwd):
            return "project_cwd"
        return None

    def _parent_name_matches(self, ppid: int, info: dict) -> bool:
        pname, known = info.get("parent_name"), self.names.get(ppid)
        return not (pname and known and str(pname).lower() != str(known).lower())

    def _track(self, pid: int, role: str, info: dict) -> None:
        self.tracked[pid] = role
        self.track_ct[pid] = info.get("create_ms")
        self.parent_of[pid] = info.get("ppid")
        self.names[pid] = info.get("name")
        info["role"] = role
        root = self._agent_root(pid, role, info.get("lineage") or [])
        if root is not None:
            self.roots[pid] = root
        info["agent_root"] = root

    def _in_project(self, path: str) -> bool:
        n = norm_path(path)
        return n == self.project_norm or n.startswith(self.project_norm + "/")

    def _quick_role(self, p: psutil.Process, ppid: int | None) -> bool:
        """便宜的初篩：名字像 agent、父程序被追蹤、或 cwd 在專案裡，才值得讀完整資訊。"""
        try:
            name = p.name().lower()
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            return False
        if name.startswith(RUNTIME_NAMES) or ppid in self.tracked or name in ("python.exe", "python", "node.exe", "node"):
            return True
        try:
            cwd = p.cwd()
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            return False
        return bool(cwd) and self._in_project(cwd)

    def scan_existing(self) -> None:
        pmap = _ppid_map()
        for p in psutil.process_iter():
            self.known_pids.add(p.pid)
            if not self._quick_role(p, pmap.get(p.pid)):
                continue
            try:
                info = self._proc_info(p, pmap.get(p.pid))
            except psutil.NoSuchProcess:
                continue
            role = self._classify(info)
            if role:
                info["lineage"] = self._lineage(info.get("ppid"))
                self._track(p.pid, role, info)
                self.emit("proc_existing", info)

    def on_new_process(self, pid: int, hint: dict | None = None, source: str = "poll",
                       ppid: int | None = None) -> None:
        """輪詢與 ETW 共用：第一次看到某個 pid 時呼叫。hint 是 ETW 給的（程序可能已經結束）。"""
        with self.pid_lock:
            if pid in self.known_pids:
                return
            self.known_pids.add(pid)
        if ppid is None and hint:
            ppid = hint.get("ppid")
        try:
            info = self._proc_info(psutil.Process(pid), ppid)
            if not info.get("cmdline") and os.name != "nt":
                # POSIX 的 fork 與 exec 之間命令列還是空的，稍等再讀一次
                time.sleep(0.03)
                info = self._proc_info(psutil.Process(pid))
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            if not hint:
                return
            # 程序已經結束（壽命比輪詢間隔短）：ETW 的核心事件仍然留下了它
            image = str(hint.get("image", ""))
            info = {"pid": pid, "ppid": hint.get("ppid"), "name": os.path.basename(image.replace("\\", "/")),
                    "exe": image, "cmdline": "", "cmdline_unavailable": True, "create_ms": chain.now_ms()}
        if hint and info.get("ppid") is None:
            info["ppid"] = hint.get("ppid")
        try:
            info["parent_name"] = psutil.Process(info["ppid"]).name()
        except Exception:
            pass
        role = self._classify(info)
        if not role:
            return
        info["lineage"] = self._lineage(info.get("ppid"))
        self._track(pid, role, info)
        info["source"] = source
        self.emit("proc", info)
        self.scan_conns(pid)  # 新程序立刻看一次連線，降低漏抓

    def on_etw_connect(self, pid: int, ip: str, port: int) -> None:
        if pid not in self.tracked:
            return
        if self._same_proc(pid) is False:
            self._forget(pid)
            return
        key = (pid, ip, port)
        with self.pid_lock:
            if key in self.seen_conns:
                return
            self.seen_conns.add(key)
        try:
            pname = psutil.Process(pid).name()
        except Exception:
            pname = ""
        self.emit("net", {"pid": pid, "proc_name": pname, "role": self.tracked.get(pid, "?"), "laddr": "",
                          "raddr": f"{ip}:{port}", "rip": ip, "rport": port, "status": "CONNECT",
                          "proto": "tcp", "source": "etw"})

    def start_backend(self) -> None:
        if self.backend_req not in ("auto", "etw"):
            self.backend_note = "使用 psutil 輪詢（指定）"
            return
        try:
            from .etw_backend import EtwSource
            src = EtwSource(lambda h: self.on_new_process(h["pid"], h, "etw"), self.on_etw_connect,
                            lambda where, e: self.log_error(where, e))
            src.start()
            self.etw, self.backend = src, "etw+poll"
            self.backend_note = "ETW 核心事件（Kernel-Process／Kernel-Network）＋ psutil 輪詢備援"
        except Exception as e:
            self.backend_note = f"ETW 無法啟用，退回 psutil 輪詢：{e}"
            if self.backend_req == "etw":
                raise

    def proc_loop(self) -> None:
        while not self.stop_evt.is_set():
            try:
                pids = set(psutil.pids())
                new = sorted(pids - self.known_pids)
                pmap = _ppid_map() if new else {}
                for pid in new:
                    self.on_new_process(pid, ppid=pmap.get(pid))
                for pid in list(self.tracked):
                    if pid not in pids:
                        self.tracked.pop(pid, None)
                        self.track_ct.pop(pid, None)
                with self.pid_lock:
                    self.known_pids &= pids
            except Exception as e:
                self.log_error("proc_loop", e)
            self.stop_evt.wait(self.proc_interval)

    def scan_conns(self, pid: int) -> None:
        try:
            p = psutil.Process(pid)
            if self._same_proc(pid, p) is False:  # pid 已被別的程序重用：那不是 agent 的連線
                self._forget(pid)
                return
            conns = p.net_connections(kind="inet")
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            return
        for c in conns:
            if not c.raddr:
                continue
            key = (pid, c.raddr.ip, c.raddr.port)
            with self.pid_lock:
                if key in self.seen_conns:
                    continue
                self.seen_conns.add(key)
            try:
                pname = p.name()
            except Exception:
                pname = ""
            self.emit("net", {
                "pid": pid, "proc_name": pname, "role": self.tracked.get(pid, "?"),
                "laddr": f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else "",
                "raddr": f"{c.raddr.ip}:{c.raddr.port}", "rip": c.raddr.ip, "rport": c.raddr.port,
                "status": c.status, "proto": "tcp" if c.type == socket.SOCK_STREAM else "udp",
            })

    def net_loop(self) -> None:
        while not self.stop_evt.is_set():
            for pid in list(self.tracked):
                self.scan_conns(pid)
            self.stop_evt.wait(self.net_interval)

    # ---------- 心跳與簽章 ----------
    def hb_loop(self) -> None:
        last_cp = time.time()
        while not self.stop_evt.is_set():
            try:
                self.hb.write_text(str(chain.now_ms()), encoding="utf-8")
                self.witness_agent_log("poll")
                self.witness_model_log()
                self.witness_eco()
                if time.time() - last_cp >= self.checkpoint_every and self.events_since_cp > 0:
                    msg = self.checkpoint()
                    last_cp = time.time()
                    if self.anchor_every and time.time() - self.last_anchor >= self.anchor_every:
                        self.anchor_async(msg)
            except Exception as e:
                self.log_error("hb_loop", e)
            self.stop_evt.wait(1.0)

    # ---------- 主流程 ----------
    def run(self, duration: float | None = None, quiet: bool = False) -> None:
        # 服務管理員或背景執行時常用 SIGTERM 叫程式結束；背景工作也可能把 SIGINT 設成忽略，所以兩個都自己接
        if threading.current_thread() is threading.main_thread():
            for sig in ("SIGTERM", "SIGINT", "SIGBREAK"):
                if hasattr(signal, sig):
                    try:
                        signal.signal(getattr(signal, sig), lambda *_: self.stop_evt.set())
                    except (ValueError, OSError):
                        pass
        self.start_backend()
        self.emit("observer_start", {
            "backend": self.backend, "backend_note": self.backend_note, "tsa_url": self.tsa_url,
            "project": self.project_dir, "project_norm": self.project_norm,
            "pid": self.self_pid, "platform": platform.platform(), "host": socket.gethostname(),
            "python": sys.version.split()[0], "pubkey": self.pub, "alg": self.signer.alg,
            "key_provider": self.signer.provider, "key_hardware": self.signer.hardware,
            "proc_interval_ms": int(self.proc_interval * 1000), "net_interval_ms": int(self.net_interval * 1000),
        })
        try:
            self.emit("agent_config", agent_config(self.project_dir))
        except Exception as e:
            self.log_error("agent_config", e)
        try:  # 設計檔快照（放在觀察者資料夾，agent 改不到）：之後用來比對電路實際被改了什麼
            from . import schdiff
            from .paths import project_state_dir
            snap = schdiff.snapshot(self.project_dir, project_state_dir(self.project_dir))
            if snap:
                self.emit("design_snapshot", {"key": snap["key"], "files": snap["files"]})
                self.commit_design(snap["key"], "start")
        except Exception as e:
            self.emit("design_snapshot_error", {"error": repr(e)[:200]})
        if self.agent_log.exists():
            self.last_agent_size = self.agent_log.stat().st_size
        self.witness_agent_log("start")

        wd = WatchdogObserver()
        handler = _FileHandler(self)
        wd.schedule(handler, self.project_dir, recursive=True)
        for p in self.extra_watch:
            if os.path.isdir(p):
                wd.schedule(handler, p, recursive=True)
        wd.start()
        t0 = time.time()
        self.scan_existing()
        self.emit("proc_scan", {"existing_tracked": len(self.tracked), "ms": int((time.time() - t0) * 1000)})
        threads = [threading.Thread(target=t, daemon=True) for t in (self.proc_loop, self.net_loop, self.hb_loop)]
        for t in threads:
            t.start()
        if not quiet:
            print(f"[SiNotary] 觀察中：{self.project_dir}")
            print(f"[SiNotary] 觀察者紀錄：{self.log}")
            print(f"[SiNotary] 程序／網路來源：{self.backend_note}")
            print("[SiNotary] 按 Ctrl+C 結束")
        try:
            end = time.time() + duration if duration else None
            while not self.stop_evt.is_set():
                if end and time.time() >= end:
                    break
                time.sleep(0.2)
        except KeyboardInterrupt:
            pass
        finally:
            self.stop_evt.set()
            wd.stop()
            wd.join(timeout=3)
            for t in threads:
                t.join(timeout=2)
            if self.etw is not None:
                self.etw.stop()
            self.witness_agent_log("stop")
            self.witness_model_log()
            try:
                self.witness_eco(final=True)
            except Exception as e:
                self.log_error("witness_eco", e)
            for t in self.anchor_threads:
                t.join(timeout=20)
            self.emit("observer_stop", {"pid": self.self_pid})
            final_msg = self.checkpoint(final=True)
            self.anchor(final_msg)  # 結束時一定錨定最後一個 checkpoint
            try:
                self.hb.unlink()
            except OSError:
                pass
            if not quiet:
                print("[SiNotary] 已停止並完成最後簽章")
