"""把兩條鏈、對帳結果、AI 報告打包成一個 JSON，給 viewer 或第三方驗證用。"""
from __future__ import annotations

import json
import time
from pathlib import Path

from . import __version__, chain
from .paths import agent_log_path, model_log_path, observer_log_path


def load(project_dir: str) -> tuple[list[dict], list[dict], list[dict]]:
    return (chain.read(agent_log_path(project_dir)), chain.read(observer_log_path(project_dir)),
            chain.read(model_log_path(project_dir)))


def make_bundle(project_dir: str, recon: dict, report: dict | None, agent: list[dict],
                observer: list[dict], model: list[dict] | None = None) -> dict:
    return {
        "format": "sinotary-bundle/2",
        "tool_version": __version__,
        "generated_at": int(time.time() * 1000),
        "project": Path(project_dir).name,
        "trusted_pubkey": recon["integrity"].get("trusted_pubkey"),
        "agent": agent,
        "observer": observer,
        "model": model or [],
        "reconcile": recon,
        "report": report,
    }


def write(bundle: dict, out: str) -> None:
    Path(out).write_text(json.dumps(bundle, ensure_ascii=False, indent=1), encoding="utf-8")
