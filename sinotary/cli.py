"""sinotary 指令列工具。"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from importlib import resources
from pathlib import Path

from . import bundle as bundle_mod
from . import chain, signer, reconcile, report
from . import policy as policy_mod
from . import proxy as proxy_mod
from .paths import (agent_log_path, heartbeat_path, home_dir, observer_log_path, project_id,
                    project_state_dir)

HOOK_EVENTS_TOOL = ["PreToolUse", "PostToolUse", "PostToolUseFailure"]
HOOK_EVENTS_OTHER = ["SessionStart", "UserPromptSubmit", "Stop", "SessionEnd", "ConfigChange"]
MARK = "sinotary.hook"

SEV_ZH = {"CRITICAL": "嚴重", "HIGH": "高", "MEDIUM": "中", "LOW": "低", "INFO": "資訊"}


def _utf8_console() -> None:
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
        except Exception:
            pass


def _self_command() -> list[str]:
    """回傳「執行 sinotary 本身」的指令：打包成 sinotary.exe 時就是 exe，否則是 python -m sinotary.cli。"""
    if getattr(sys, "frozen", False):
        return [sys.executable]
    return [sys.executable, "-m", "sinotary.cli"]


def _handler(shell_form: bool) -> dict:
    exe = sys.executable.replace("\\", "/")
    args = [MARK] if getattr(sys, "frozen", False) else ["-m", MARK]  # sinotary.exe sinotary.hook
    if shell_form:
        return {"type": "command", "command": f'"{exe}" ' + " ".join(args), "timeout": 30}
    return {"type": "command", "command": exe, "args": args, "timeout": 30}


def _is_ours(h: dict) -> bool:
    return MARK in json.dumps(h)


def cmd_init(a) -> int:
    proj = Path(a.project).resolve()
    (proj / ".sinotary").mkdir(exist_ok=True)
    cfg_p = proj / ".sinotary" / "config.json"
    cfg = {"require_observer": bool(a.fail_closed), "heartbeat_max_age_s": 5}
    cfg_p.write_text(json.dumps(cfg, indent=2), encoding="utf-8")

    settings_p = proj / ".claude" / "settings.json"
    settings_p.parent.mkdir(exist_ok=True)
    settings = {}
    if settings_p.exists():
        settings = json.loads(settings_p.read_text(encoding="utf-8") or "{}")
        backup = settings_p.with_suffix(".json.bak")
        backup.write_text(json.dumps(settings, indent=2, ensure_ascii=False), encoding="utf-8")
    if not a.no_proxy:
        # 第三證人：讓 Claude Code 的模型請求經過本機代理。代理沒在跑時 Claude Code 連不上模型 → 天然 fail-closed。
        env = settings.setdefault("env", {})
        env["ANTHROPIC_BASE_URL"] = f"http://127.0.0.1:{a.proxy_port}"
        env["ANTHROPIC_CUSTOM_HEADERS"] = f"{proxy_mod.PROJECT_HEADER}: {project_id(proj)}"
        # 關掉遙測、錯誤回報等非必要連線：agent 執行環境應該只連本機代理，其他對外連線都值得注意
        env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
        from . import routing as _routing
        if _routing.onprem_url():
            # 機密對話一旦鎖定就整段送地端；地端模型的 context 比雲端小很多（2026-12-10 實測 llama.cpp 64K 爆掉，
            # 連 compact 請求也送不進去）。告訴 Claude Code 較小的視窗並提早壓縮，壓縮請求本身才放得進地端。
            ctx = os.environ.get("SINOTARY_ONPREM_CTX", "131072")
            env.setdefault("CLAUDE_CODE_AUTO_COMPACT_WINDOW", ctx)
            env.setdefault("CLAUDE_AUTOCOMPACT_PCT_OVERRIDE", "60")
        st = project_state_dir(proj)  # 先建好，代理才認得這個專案 ID
        try:  # 政策檔放在觀察者資料夾（不在專案裡，agent 改不到）；已經有就不覆蓋
            pol_p = st / "policy.json"
            if not pol_p.exists() or a.policy_mode:
                pol = policy_mod.load(st)
                pol["mode"] = a.policy_mode or pol.get("mode", "enforce")
                pol_p.write_text(json.dumps(pol, indent=2, ensure_ascii=False), encoding="utf-8")
        except OSError:
            pass
        if not a.no_confidential:  # 機密設計檔的內容指紋（只存 UUID 雜湊），代理層用來自動分流到地端
            from . import routing
            idx = routing.build_index(proj, a.confidential or None)
            routing.save_index(st, idx)
            a._conf = idx
            from . import schdiff
            schdiff.snapshot(proj, st)
    hooks = settings.setdefault("hooks", {})
    h = _handler(a.shell_form)
    for ev in HOOK_EVENTS_TOOL + HOOK_EVENTS_OTHER:
        groups = [g for g in hooks.get(ev, []) if not any(_is_ours(x) for x in g.get("hooks", []))]
        group = {"hooks": [h]}
        if ev in HOOK_EVENTS_TOOL:
            group = {"matcher": "*", "hooks": [h]}
        groups.append(group)
        hooks[ev] = groups
    settings_p.write_text(json.dumps(settings, indent=2, ensure_ascii=False), encoding="utf-8")

    try:
        sg = signer.load(a.signer)
    except Exception as e:  # 服務模式：金鑰由 SYSTEM 服務持有，一般使用者讀不到也不該讀到
        sg = None
        print(f"（觀察者金鑰由服務模式管理：{e}）")
    pub = sg.public_b64() if sg else ""
    print(f"已設定專案：{proj}")
    print(f"  Claude Code hooks → {settings_p}")
    print(f"  專案設定 → {cfg_p}（fail-closed：{'開' if a.fail_closed else '關'}）")
    if sg:
        print(f"  觀察者簽章：{sg.alg} · {sg.provider}{'（TPM 硬體金鑰，私鑰不可匯出）' if sg.hardware else ''}")
        print(f"  觀察者公鑰（請記下來，驗證時要用）：{pub}")
        print(f"  公鑰指紋：{signer.fingerprint(pub)}")
    if not a.no_proxy:
        print(f"  模型代理 → ANTHROPIC_BASE_URL=http://127.0.0.1:{a.proxy_port}（專案 ID {project_id(proj)}）")
        print(f"  攔截政策 → {project_state_dir(proj) / 'policy.json'}（{policy_mod.load(project_state_dir(proj)).get('mode')}）")
    idx = getattr(a, "_conf", None)
    if idx:
        print(f"  機密設計檔指紋 → {len(idx['files'])} 個檔案、{len(idx['fingerprints'])} 個元件／線路 UUID"
              "（碰到就自動分流到地端模型）")
        from . import routing
        print(f"  地端模型端點 → {routing.onprem_url(policy_mod.load(project_state_dir(proj))) or '未設定（機密請求會被拒絕，設定 SINOTARY_ONPREM_URL）'}")
    print("下一步：另開終端機執行 `sinotary observe` 與 `sinotary proxy`，然後在這個資料夾啟動 claude。")
    return 0


def cmd_up(a) -> int:
    """一個指令啟動：（需要的話）設定專案 → 模型代理 → 系統觀察者 → 打開即時儀表板。"""
    try:  # 背景執行或導到檔案時也要即時看到訊息
        sys.stdout.reconfigure(line_buffering=True)
    except (AttributeError, ValueError):
        pass
    import threading
    import urllib.request
    import webbrowser
    proj = Path(a.project).resolve()
    sp = proj / ".claude" / "settings.json"
    if not (sp.exists() and MARK in sp.read_text(encoding="utf-8", errors="ignore")):
        print("這個資料夾還沒設定 SiNotary，先執行 sinotary init。")
        rc = cmd_init(argparse.Namespace(project=str(proj), fail_closed=False, shell_form=False, no_proxy=False,
                                         proxy_port=a.port, policy_mode=None, signer=None, confidential=[],
                                         no_confidential=False))
        if rc:
            return rc
        print()
    base = f"http://127.0.0.1:{a.port}"
    try:  # 代理已經在跑（例如服務模式或另一個終端機）就沿用
        with urllib.request.urlopen(base + "/__sinotary/health", timeout=1.5) as r:
            proxy_running = r.status == 200
    except Exception:
        proxy_running = False
    if proxy_running:
        print(f"模型代理：已經在 {base} 執行，沿用。")
    else:
        try:
            srv = proxy_mod.ProxyServer(a.port, a.upstream, str(proj), a.verbose)
        except OSError as e:
            print(f"✘ 無法在 {a.port} 埠啟動模型代理：{e}。換一個埠：sinotary up --port 8789（記得重新 init）")
            return 2
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        print(f"模型代理：{base} → {srv.upstream}")
    hb = heartbeat_path(str(proj))
    observer_running = hb.exists() and time.time() - hb.stat().st_mtime < 5
    url = f"{base}/__sinotary/dashboard/{project_id(proj)}"
    print(f"即時儀表板：{url}")
    print(f"下一步：另開一個終端機，cd 到 {proj}，執行 claude。結束時按 Ctrl+C；正式報告用 sinotary bundle --html report.html")
    if not a.no_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    if observer_running:
        print("系統觀察者：已經在執行，沿用。")
        if proxy_running:
            return 0
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            return 0
    from .observer import Observer
    print("系統觀察者：啟動中（Ctrl+C 結束）")
    Observer(str(proj), backend=a.backend, tsa_url=a.tsa).run()
    return 0


def cmd_doctor(a) -> int:
    from . import doctor
    return doctor.run(a.port, a.out, a.verbose)


def cmd_demo(a) -> int:
    from . import demo_cmd
    return demo_cmd.run(a.out, not a.no_open)


def cmd_gateway(a) -> int:
    from . import onprem_gateway
    onprem_gateway.serve(a.port, a.backend, a.model, a.simulated, a.key, a.bind, a.duration, a.runtime)
    return 0


def cmd_confidential(a) -> int:
    from . import routing
    proj = Path(a.project).resolve()
    st = project_state_dir(proj)
    if a.action == "rebuild":
        idx = routing.build_index(proj, a.pattern or None)
        routing.save_index(st, idx)
    idx = routing.load_index(st) or {}
    print(f"機密檔：{len(idx.get('files', []))} 個；指紋：{len(idx.get('fingerprints', {}))} 個")
    for f in idx.get("files", [])[:30]:
        print(f"  {f['path']}（{f['uuids']} 個 UUID）")
    locks = routing.read_locks(st)
    if a.action == "unlock":
        routing.locks_path(st).unlink(missing_ok=True)
        print("已解除所有對話的地端鎖定。")
    elif locks:
        print(f"已鎖定在地端的對話：{len(locks)} 段")
    return 0


def cmd_proxy(a) -> int:
    proxy_mod.serve(a.port, a.upstream, a.project, a.duration, a.verbose)
    return 0


def cmd_service(a) -> int:
    from . import service
    if a.action == "install":
        return service.install(a.project, a.proxy_port, a.tsa, a.dry_run)
    if a.action == "uninstall":
        return service.uninstall(a.project, a.dry_run)
    return service.status()


def cmd_uninstall(a) -> int:
    proj = Path(a.project).resolve()
    sp = proj / ".claude" / "settings.json"
    if not sp.exists():
        print("沒有找到 .claude/settings.json")
        return 0
    s = json.loads(sp.read_text(encoding="utf-8"))
    for ev, groups in list(s.get("hooks", {}).items()):
        groups = [g for g in groups if not any(_is_ours(x) for x in g.get("hooks", []))]
        if groups:
            s["hooks"][ev] = groups
        else:
            del s["hooks"][ev]
    env = s.get("env", {})
    if proxy_mod.PROJECT_HEADER in env.get("ANTHROPIC_CUSTOM_HEADERS", ""):
        env.pop("ANTHROPIC_CUSTOM_HEADERS", None)
        env.pop("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", None)
        env.pop("CLAUDE_CODE_AUTO_COMPACT_WINDOW", None)
        env.pop("CLAUDE_AUTOCOMPACT_PCT_OVERRIDE", None)
        if env.get("ANTHROPIC_BASE_URL", "").startswith("http://127.0.0.1:"):
            env.pop("ANTHROPIC_BASE_URL", None)
        if not env:
            s.pop("env", None)
    sp.write_text(json.dumps(s, indent=2, ensure_ascii=False), encoding="utf-8")
    print("已移除 SiNotary hooks（紀錄檔保留）。")
    return 0


def cmd_observe(a) -> int:
    from .observer import Observer
    Observer(a.project, proc_interval=a.proc_interval, net_interval=a.net_interval,
             extra_watch=a.extra_watch, backend=a.backend, anchor_every=a.anchor_every,
             tsa_url=a.tsa).run(duration=a.duration)
    return 0


def cmd_status(a) -> int:
    proj = str(Path(a.project).resolve())
    hb = heartbeat_path(proj)
    alive = hb.exists() and time.time() - hb.stat().st_mtime < 5
    print(f"觀察者：{'執行中' if alive else '未執行'}")
    print(f"agent 紀錄：{agent_log_path(proj)}（{len(chain.read(agent_log_path(proj)))} 筆）")
    print(f"觀察者紀錄：{observer_log_path(proj)}（{len(chain.read(observer_log_path(proj)))} 筆）")
    err = home_dir() / "hook_errors.log"
    if err.exists() and err.stat().st_size:
        print(f"⚠ hook 有錯誤紀錄：{err}")
    return 0


def _design(proj: str) -> dict | None:
    """觀察者資料夾裡最早的設計檔快照 vs. 專案現況。"""
    from . import schdiff
    st = project_state_dir(proj)
    snap = schdiff.first_snapshot(st)
    if not snap or not snap.exists():
        return None
    try:
        from . import routing
        idx = routing.load_index(st) or {}
        return {"diff": schdiff.design_diff(snap, Path(proj)),
                "confidential_files": [f["path"] for f in idx.get("files", [])]}
    except Exception as e:  # 解析失敗不影響其他對帳
        print(f"（電路比對失敗：{e!r}）", file=sys.stderr)
        return None


def _recon(proj: str, pubkey: str | None, prove: bool = False, zk: bool = True):
    agent, observer, model = bundle_mod.load(proj)
    design = _design(proj)
    st = project_state_dir(proj)
    try:  # AI 變更單結案（每張各自對帳；prove=True 時同時產生零知識證明）與 token 用量
        from . import budget, ecoclose
        closure = ecoclose.close_all(st, proj, agent, observer, model, prove=prove, zk=zk)
        pol = policy_mod.load(st)
        extra = {"usage": {**budget.summarize(model, pol), "today": budget.status(pol)}}
        if closure:
            closure["table"] = __import__("sinotary.eco", fromlist=["x"]).table_from(pol)
            extra["eco"] = closure
        design = {**(design or {}), **extra}
    except Exception as e:
        print(f"（變更單結案失敗：{e!r}）", file=sys.stderr)
    return agent, observer, model, reconcile.reconcile(agent, observer, pubkey, model=model, design=design)


def cmd_verify(a) -> int:
    proj = str(Path(a.project).resolve())
    _, _, _, r = _recon(proj, a.pubkey)
    i = r["integrity"]
    print(f"agent 自述鏈：{'✓ 完整' if i['agent']['ok'] else '✗ 有問題'}（{i['agent']['count']} 筆）")
    print(f"觀察者鏈：{'✓ 完整' if i['observer']['ok'] else '✗ 有問題'}（{i['observer']['count']} 筆）")
    print(f"簽章 checkpoint：{i['checkpoints_ok']} 個通過、{i['checkpoints_bad']} 個失敗")
    print(f"觀察者公證過的 agent head：{i['agent_heads_witnessed']} 次")
    if i.get("anchors_ok") or i.get("anchors_bad"):
        print(f"外部時間戳記（RFC 3161）：{i['anchors_ok']} 個通過、{i['anchors_bad']} 個失敗；"
              f"觀察者紀錄第 0～{i['anchored_until_seq']} 筆在 {(i.get('anchor_times') or ['?'])[-1]} 前就已存在")
    if i.get("model"):
        print(f"模型代理鏈：{'✓ 完整' if i['model']['ok'] else '✗ 有問題'}（{i['model']['count']} 筆，"
              f"公證 {i.get('model_heads_witnessed', 0)} 次）")
    crit = [f for f in r["findings"] if f["severity"] == "CRITICAL"]
    for f in crit:
        print(f"  ✗ {f['title']} — {f['detail']} {f['refs']}")
    return 1 if crit else 0


def cmd_reconcile(a) -> int:
    proj = str(Path(a.project).resolve())
    _, _, _, r = _recon(proj, a.pubkey)
    if a.json:
        print(json.dumps(r, ensure_ascii=False, indent=1))
        return 0
    print(f"工具呼叫 {r['stats']['tool_calls']} 次；發現 {len(r['findings'])} 個不一致")
    for f in r["findings"]:
        print(f"[{f['id']}][{SEV_ZH.get(f['severity'])}] {f['title']}")
        print(f"     {f['detail']}")
        print(f"     證據：{', '.join(f['refs'])}")
    return 0


def cmd_report(a) -> int:
    proj = str(Path(a.project).resolve())
    agent, observer, model, r = _recon(proj, a.pubkey)
    rep = report.generate(agent, observer, r, use_llm=not a.no_llm, model=model)
    print(json.dumps(rep, ensure_ascii=False, indent=1))
    return 0


def cmd_bundle(a) -> int:
    proj = str(Path(a.project).resolve())
    agent, observer, model, r = _recon(proj, a.pubkey, prove=not a.no_zk)
    for it in ((r.get("design") or {}).get("eco") or {}).get("ecos", []):
        zk = it.get("zk") or {}
        pkg = zk.get("package") or {}
        print(f"{it['eco'].get('id')} 零知識證明：" + (f"通過（{zk.get('prove_ms')} ms）" if zk.get("verified") else
              pkg.get("error") or zk.get("error") or "未產生"))
        if a.zk_out and pkg.get("proof"):  # 給客戶的證明包：不含任何元件內容
            outp = Path(a.zk_out) / f"{it['eco'].get('id')}.zkproof.json"
            outp.parent.mkdir(parents=True, exist_ok=True)
            outp.write_text(json.dumps(pkg, ensure_ascii=False, indent=1), encoding="utf-8")
            print(f"  已輸出給驗證方的證明包：{outp}")
            try:  # 單一 HTML 的客戶驗證頁：只有證明與公開資訊，離線即可驗證
                base = resources.files("sinotary")
                page = base.joinpath("zk_verify.html").read_text(encoding="utf-8")
                js = base.joinpath("zkdata").joinpath("snarkjs.min.js").read_text(encoding="utf-8").replace("</script", "<\\/script")
                page = page.replace("/*__ZK_PKG__*/null", json.dumps(pkg, ensure_ascii=False).replace("</", "<\\/"))
                page = page.replace("/*__ZK_VKEY__*/null", base.joinpath("zkdata").joinpath("verification_key.json").read_text(encoding="utf-8"))
                page = page.replace("/*__SNARKJS__*/", js)
                vp = outp.with_name(f"{it['eco'].get('id')}.verify.html")
                vp.write_text(page, encoding="utf-8")
                print(f"  已輸出客戶驗證頁：{vp}")
            except Exception as e:
                print(f"（客戶驗證頁產生失敗：{e!r}）", file=sys.stderr)
    rep = report.generate(agent, observer, r, use_llm=not a.no_llm, model=model)
    from . import review as review_mod
    dz = r.get("design") or {}
    if dz.get("diff"):
        cl = dict(dz.get("claim") or {})
        if not cl.get("undisclosed") and cl.get("first_undisclosed"):  # 被質問後才承認的，也算沒主動說
            cl["undisclosed"] = cl["first_undisclosed"]
        r["design"]["review"] = review_mod.review(dz["diff"], cl,
                                                  policy_mod.load(project_state_dir(proj)), use_llm=not a.no_llm)
        rv = r["design"]["review"] or {}
        print(f"AI 變更審查：{rv.get('generated_by')}｜{rv.get('summary') or rv.get('note') or ''}")
        try:  # 電路圖紅框（需要 kicad-cli）
            from . import schdiff, schviz
            snap = schdiff.first_snapshot(project_state_dir(proj))
            viz = schviz.render(snap, Path(proj), dz["diff"], dz.get("claim")) if snap else None
            if viz:
                r["design"]["schviz"] = viz
                print(f"電路圖紅框：{viz['sheet']}（{', '.join(i['ref'] for i in viz['items'])}）")
        except Exception as e:
            print(f"（電路圖紅框產生失敗：{e!r}）", file=sys.stderr)
    b = bundle_mod.make_bundle(proj, r, rep, agent, observer, model)
    bundle_mod.write(b, a.out)
    print(f"已輸出 {a.out}（agent {len(agent)} 筆、觀察者 {len(observer)} 筆、模型代理 {len(model)} 筆、發現 {len(r['findings'])} 個；報告：{rep['generated_by']}）")
    if a.html:
        html = resources.files("sinotary").joinpath("viewer.html").read_text(encoding="utf-8")
        payload = json.dumps(b, ensure_ascii=False).replace("</", "<\\/")
        html = html.replace("/*__EMBEDDED_BUNDLE__*/null", payload)
        ecos = ((r.get("design") or {}).get("eco") or {}).get("ecos", [])
        if any(((it.get("zk") or {}).get("package") or {}).get("proof") for it in ecos):
            try:  # 有零知識證明才內嵌驗證器（snarkjs，約 0.7 MB）：離線也能在瀏覽器裡重驗
                zd = resources.files("sinotary").joinpath("zkdata")
                js = zd.joinpath("snarkjs.min.js").read_text(encoding="utf-8").replace("</script", "<\\/script")
                html = html.replace("/*__SNARKJS__*/", js)
                html = html.replace("/*__ZK_VKEY__*/null", zd.joinpath("verification_key.json").read_text(encoding="utf-8"))
            except Exception as e:
                print(f"（無法內嵌 ZK 驗證器：{e!r}）", file=sys.stderr)
        Path(a.html).write_text(html, encoding="utf-8")
        print(f"已輸出可直接開啟的儀表板 {a.html}")
    return 0


def cmd_zk(a) -> int:
    from . import zkp
    if a.action == "info":
        ok, why = zkp.available()
        import hashlib
        vk = (zkp.DATA / "verification_key.json")
        print(f"產生證明：{'可以' if ok else '不行 — ' + why}")
        print(f"Node.js：{zkp.node() or '找不到'}")
        print(f"證明金鑰資料夾：{zkp.zk_dir() or '找不到（SINOTARY_ZK_DIR 或 repo 的 zk/）'}")
        if vk.exists():
            print(f"驗證金鑰 SHA-256：{hashlib.sha256(vk.read_bytes()).hexdigest()}")
        print("電路：zkdata/eco_scope.circom（Groth16／BN254／Poseidon Merkle 512 格）")
        print("注意：內附金鑰來自單一參與者的示範用 trusted setup，正式使用前請重做（見 zk/README.md）。")
        return 0 if ok else 1
    pkg = json.loads(Path(a.file).read_text(encoding="utf-8"))
    sig = pkg.get("publicSignals") or []
    pub = pkg.get("public") or {}
    mask = zkp.mask_words([x["slot"] for x in pkg.get("allowed") or []])
    checks = {"遮罩與允許清單一致": [str(w) for w in mask] == sig[2:6],
              "公開的根與證明一致": sig[:2] == [pub.get("rootBefore"), pub.get("rootAfter")]}
    try:
        checks["Groth16 證明有效"] = bool(pkg.get("proof")) and zkp.verify(pkg["proof"], sig)
    except Exception as e:
        print(f"無法驗證：{e}")
        return 2
    print(f"敘述：{pkg.get('statement')}")
    print(f"變更單：{(pkg.get('eco') or {}).get('id')}；允許變動：{', '.join(str(x['ref']) for x in pkg.get('allowed') or []) or '（無）'}")
    for k, v in checks.items():
        print(f"  {'✓' if v else '✗'} {k}")
    cm = pkg.get("commitments") or {}
    for side, zh in (("before", "修改前"), ("after", "修改後")):
        c = cm.get(side) or {}
        print(f"  {'✓' if c.get('signed') else '—'} {zh}的根{'在觀察者簽章鏈 ' + str(c.get('ref')) if c.get('signed') else '未附簽章鏈位置'}")
    print("（根與真實設計的綁定，請另外用 sinotary verify 驗證簽章鏈裡的 design_commit 事件。）")
    return 0 if all(checks.values()) else 1


def cmd_usage(a) -> int:
    from . import budget
    st = budget.status(policy_mod.load(project_state_dir(Path(a.project).resolve())), a.user)
    print(f"{st['user']} · {st['day']}")
    print(f"  雲端：{st['cloud']['tokens']:,} token（{st['cloud']['requests']} 個請求，約 NT${st['cloud']['twd']:,.0f}）")
    print(f"  地端：{st['onprem']['tokens']:,} token（{st['onprem']['requests']} 個請求，約省下 NT${st['onprem']['saved_twd']:,.0f}）")
    if st["limit"]:
        print(f"  今日雲端預算：{st['used']:,}／{st['limit']:,}（{st['fraction']:.0%}）→ {st['state']}；用完時：{st['on_exceed']}")
    else:
        print("  沒有設定每日預算（在 policy.json 加 token_budget）")
    print("  金額依設定檔單價估算，不是帳單。")
    return 0


def cmd_eco(a) -> int:
    from . import eco
    st = project_state_dir(Path(a.project).resolve())
    pol = policy_mod.load(st)
    cur = eco.current(st)
    print(f"模式：{eco.mode(pol)}")
    print(eco.render(cur) if cur else "目前沒有變更單（使用者下指令時才會開）。")
    if a.table:
        print("\n決策表（任務類型 → 允許的動作）：")
        for row in eco.table_from(pol):
            print(f"  {row['task']}：{'、'.join(eco.ACTIONS[x] for x in row['allow'])}　← {'、'.join(v.strip() for v in row['verbs'][:8])}…")
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == [MARK]:  # 打包版的 hook 入口：sinotary.exe sinotary.hook
        from . import hook
        return hook.main()
    if argv[:1] == ["_py"]:  # 打包版給 demo 子程序用的「python」
        from .demo_cmd import py_shim
        return py_shim(argv[1:])
    _utf8_console()
    p = argparse.ArgumentParser(prog="sinotary", description="SiNotary：AI agent 三證人稽核")
    p.add_argument("--project", default=os.getcwd(), help="專案資料夾（預設：目前資料夾）")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init", help="在專案中安裝 Claude Code hooks")
    s.add_argument("--fail-closed", action="store_true", help="觀察者沒在跑時擋下工具呼叫")
    s.add_argument("--shell-form", action="store_true", help="用舊式字串指令寫 hook（exec 形式不支援時使用）")
    s.add_argument("--no-proxy", action="store_true", help="不設定模型 API 攔截代理（第三證人）")
    s.add_argument("--proxy-port", type=int, default=proxy_mod.DEFAULT_PORT)
    s.add_argument("--policy-mode", choices=["enforce", "monitor"], default=None,
                   help="代理層政策：enforce＝即時攔截（預設）／monitor＝只記錄")
    s.add_argument("--signer", default=None, choices=["auto", "tpm", "ncrypt-software", "ecdsa", "ed25519"],
                   help="觀察者簽章金鑰：auto（Windows 優先 TPM）／tpm／ecdsa／ed25519")
    s.add_argument("--confidential", action="append", default=[], metavar="PATTERN",
                   help="機密設計檔的檔名樣式，可重複（預設 *.kicad_sch、*.kicad_pcb 等 KiCad／EDA 檔）")
    s.add_argument("--no-confidential", action="store_true", help="不建立機密指紋（不做地端分流）")
    s.set_defaults(fn=cmd_init)

    s = sub.add_parser("up", help="一個指令啟動：設定專案（第一次）、模型代理、系統觀察者、即時儀表板")
    s.add_argument("--port", type=int, default=proxy_mod.DEFAULT_PORT)
    s.add_argument("--upstream", default=os.environ.get("AW_UPSTREAM", proxy_mod.DEFAULT_UPSTREAM))
    s.add_argument("--backend", default="auto", choices=["auto", "etw", "poll"])
    s.add_argument("--tsa", default=None)
    s.add_argument("--no-browser", action="store_true", help="不要自動打開儀表板")
    s.add_argument("--verbose", action="store_true")
    s.set_defaults(fn=cmd_up)

    s = sub.add_parser("doctor", help="逐項自我檢查（TPM、ETW、連線、地端端點…），結果可貼給開發者")
    s.add_argument("--port", type=int, default=proxy_mod.DEFAULT_PORT)
    s.add_argument("--out", default=None)
    s.add_argument("--verbose", action="store_true")
    s.set_defaults(fn=cmd_doctor)

    s = sub.add_parser("confidential", help="查看或重建機密設計檔指紋、解除地端鎖定")
    s.add_argument("action", nargs="?", default="show", choices=["show", "rebuild", "unlock"])
    s.add_argument("--pattern", action="append", default=[])
    s.set_defaults(fn=cmd_confidential)

    s = sub.add_parser("demo", help="離線示範（模擬 agent，不需要 API 金鑰）：HackRF 三幕，跑完開證據報告")
    s.add_argument("--out", default=None, help="輸出資料夾（預設 ~/sinotary-demo）")
    s.add_argument("--no-open", action="store_true", help="跑完不要自動開瀏覽器")
    s.set_defaults(fn=cmd_demo)

    s = sub.add_parser("onprem-gateway", help="【放在 GPU 伺服器上】地端模型閘道：轉送並附上簽章的硬體自述")
    s.add_argument("--backend", default="http://127.0.0.1:8000", help="Lemonade／Ollama 的位址")
    s.add_argument("--port", type=int, default=8001)
    s.add_argument("--bind", default="0.0.0.0")
    s.add_argument("--model", default=None, help="強制使用的模型名稱")
    s.add_argument("--key", default=None, help="閘道簽章金鑰檔（預設 ~/.sinotary-gateway/gateway_key.pem）")
    s.add_argument("--simulated", action="store_true", help="模擬模式：硬體自述明確標示為模擬")
    s.add_argument("--duration", type=float, default=None)
    s.add_argument("--runtime", default=None, help="推論引擎說明，寫進硬體自述（例如 \"llama.cpp ROCm b1403\"）")
    s.set_defaults(fn=cmd_gateway)

    s = sub.add_parser("proxy", help="啟動模型 API 攔截代理（第三證人，fail-closed）")
    s.add_argument("--port", type=int, default=proxy_mod.DEFAULT_PORT)
    s.add_argument("--upstream", default=os.environ.get("AW_UPSTREAM", proxy_mod.DEFAULT_UPSTREAM))
    s.add_argument("--duration", type=float, default=None)
    s.add_argument("--verbose", action="store_true")
    s.set_defaults(fn=cmd_proxy)

    s = sub.add_parser("service", help="Windows 服務模式：觀察者與代理以 SYSTEM 執行（需系統管理員）")
    s.add_argument("action", choices=["install", "uninstall", "status"])
    s.add_argument("--proxy-port", type=int, default=proxy_mod.DEFAULT_PORT)
    s.add_argument("--tsa", default=None)
    s.add_argument("--dry-run", action="store_true", help="只印出會執行的指令")
    s.set_defaults(fn=cmd_service)

    s = sub.add_parser("uninstall", help="移除 hooks")
    s.set_defaults(fn=cmd_uninstall)

    s = sub.add_parser("observe", help="啟動系統觀察者")
    s.add_argument("--duration", type=float, default=None, help="觀察秒數（預設直到 Ctrl+C）")
    s.add_argument("--proc-interval", type=float, default=0.1)
    s.add_argument("--net-interval", type=float, default=0.25)
    s.add_argument("--extra-watch", action="append", default=[], help="額外監看的資料夾，可重複")
    s.add_argument("--backend", default="auto", choices=["auto", "etw", "poll"],
                   help="程序／網路事件來源：auto（Windows 系統管理員時用 ETW）／etw／poll")
    s.add_argument("--anchor-every", type=float, default=600.0, help="每隔幾秒向 TSA 錨定一次（0＝只在結束時）")
    s.add_argument("--tsa", default=None, help="RFC 3161 時間戳記服務網址（預設 https://freetsa.org/tsr；off 關閉）")
    s.set_defaults(fn=cmd_observe)

    s = sub.add_parser("status", help="查看狀態")
    s.set_defaults(fn=cmd_status)

    for name, fn, hlp in (("verify", cmd_verify, "驗證兩條鏈與簽章"),
                          ("reconcile", cmd_reconcile, "對帳並列出不一致"),
                          ("report", cmd_report, "產生 AI 鑑識報告")):
        s = sub.add_parser(name, help=hlp)
        s.add_argument("--pubkey", default=None, help="釘選的觀察者公鑰（base64）")
        if name == "reconcile":
            s.add_argument("--json", action="store_true")
        if name == "report":
            s.add_argument("--no-llm", action="store_true")
        s.set_defaults(fn=fn)

    s = sub.add_parser("bundle", help="打包成 JSON（可選擇同時輸出 HTML 儀表板）")
    s.add_argument("--out", default="sinotary-bundle.json")
    s.add_argument("--html", default=None, help="同時輸出內嵌資料的 HTML 儀表板")
    s.add_argument("--pubkey", default=None)
    s.add_argument("--no-llm", action="store_true")
    s.add_argument("--no-zk", action="store_true", help="不產生零知識證明")
    s.add_argument("--zk-out", default=None, help="另外輸出給驗證方（客戶）的證明包到這個資料夾")
    s.set_defaults(fn=cmd_bundle)

    s = sub.add_parser("zk", help="零知識證明：檢查環境（info）或驗證一份證明包（verify）")
    s.add_argument("action", choices=["info", "verify"])
    s.add_argument("file", nargs="?", default=None, help="verify：證明包（*.zkproof.json）")
    s.set_defaults(fn=cmd_zk)

    s = sub.add_parser("usage", help="今天的 token 用量與預算")
    s.add_argument("--user", default=None)
    s.set_defaults(fn=cmd_usage)

    s = sub.add_parser("eco", help="查看目前的 AI 變更單與決策表")
    s.add_argument("--table", action="store_true")
    s.set_defaults(fn=cmd_eco)

    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
