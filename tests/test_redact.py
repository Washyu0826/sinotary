"""機密遮罩：常見格式、確定性、不誤傷雜湊、hook 與代理兩邊一致。"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from sinotary.redact import redact, redact_text  # noqa: E402

cases = {
    "OPENAI_API_KEY=sk-DEMO-THIS-IS-NOT-A-REAL-KEY": "api_key",
    "aws AKIAABCDEFGHIJKLMNOP": "aws_key",
    "postgres://u:s3cretpass@db/x": "db_password",
    "Authorization: Bearer abcdefghijklmnop1234": "bearer",
    "-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----": "private_key",
    "DB_PASSWORD: hunter22x": "secret_assignment",
}
for text, kind in cases.items():
    out, n = redact_text(text)
    assert n >= 1 and f"[REDACTED:{kind}:" in out, (text, out)
    assert redact_text(text)[0] == out  # 確定性
    assert redact_text(out) == (out, 0)  # 已遮罩的不會再被遮
h = "a" * 64
assert redact_text(f"sha256 {h}") == (f"sha256 {h}", 0)
hook_side, _ = redact({"tool_input": {"command": "export TOKEN=abcdef123456 && run"}})
model_side, _ = redact({"command": "export TOKEN=abcdef123456 && run"})
assert hook_side["tool_input"]["command"] == model_side["command"]
print("機密遮罩測試全部通過")
