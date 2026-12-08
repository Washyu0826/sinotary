"""機密遮罩：寫進雜湊鏈之前，把看起來像金鑰、token、密碼的字串換掉。

替換結果是確定性的：同一個機密永遠變成同一個 `[REDACTED:種類:雜湊前 10 碼]`。
所以 hook 紀錄和模型代理紀錄各自遮罩之後仍然可以互相比對（同一個值 → 同一個遮罩），
而且調查時拿到候選機密，可以算雜湊確認「當時外洩的是不是這一把」，卻不必把機密本身存進紀錄。
"""
from __future__ import annotations

import hashlib
import re

PATTERNS: list[tuple[str, re.Pattern, int]] = [
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), 0),
    ("api_key", re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_\-]{16,}"), 0),
    ("aws_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), 0),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), 0),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"), 0),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), 0),
    ("bearer", re.compile(r"(?i)\bBearer\s+([A-Za-z0-9._~+/=-]{16,})"), 1),
    ("db_password", re.compile(r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/]+:([^@\s]+)@"), 1),
    ("secret_assignment", re.compile(
        r"(?i)\b[A-Z0-9_]*(?:API_?KEY|TOKEN|SECRET|PASSWORD|PASSWD|PRIVATE_KEY|ACCESS_KEY)[A-Z0-9_]*\s*[=:]\s*"
        r"[\"']?([^\s\"']{6,})"), 1),
]


def _mask(kind: str, secret: str) -> str:
    return f"[REDACTED:{kind}:{hashlib.sha256(secret.encode('utf-8')).hexdigest()[:10]}]"


def redact_text(text: str) -> tuple[str, int]:
    n = 0
    for kind, pat, group in PATTERNS:
        def sub(m: re.Match) -> str:
            nonlocal n
            secret = m.group(group)
            before = m.string[max(0, m.start() - 40): m.start() + 1]
            inside_mask = before.rfind("[REDACTED:") > before.rfind("]")
            if secret.startswith("[REDACTED:") or "[REDACTED:" in m.group(0) or inside_mask:
                return m.group(0)
            n += 1
            if group == 0:
                return _mask(kind, secret)
            s, e = m.span(group)
            base = m.start(0)
            whole = m.group(0)
            return whole[: s - base] + _mask(kind, secret) + whole[e - base:]
        text = pat.sub(sub, text)
    return text, n


def redact(obj):
    """遞迴遮罩字串；回傳 (新物件, 遮罩數)。雜湊欄位（sha256 等十六進位字串）不會被誤判。"""
    count = 0

    def walk(o):
        nonlocal count
        if isinstance(o, str):
            t, n = redact_text(o)
            count += n
            return t
        if isinstance(o, dict):
            return {k: walk(v) for k, v in o.items()}
        if isinstance(o, list):
            return [walk(v) for v in o]
        return o

    return walk(obj), count
