"""RFC 3161：請求、回應驗證、竄改偵測（用本機 TSA）。"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.dirname(HERE), os.path.join(os.path.dirname(HERE), "demo")]
from sinotary import anchor  # noqa: E402
import local_tsa  # noqa: E402

d = anchor.anchor_message("41:abc")
req, nonce = anchor.build_request(d)
tsr = local_tsa.respond(req)
v = anchor.verify_response(tsr, d, nonce)
assert v["ok"], v
assert "Demo TSA" in v["tsa_subject"] and v["gen_time"]
print("✓ 時間戳記驗證通過：", v["gen_time"], v["tsa_subject"])

v2 = anchor.verify_response(tsr, anchor.anchor_message("41:abd"), nonce)
assert not v2["ok"] and any("雜湊" in p for p in v2["problems"])
print("✓ checkpoint 被換掉會被抓到")

v3 = anchor.verify_response(tsr, d, nonce + 1)
assert not v3["ok"] and any("nonce" in p for p in v3["problems"])
print("✓ 重放的回應會被抓到")

bad = bytearray(tsr)
i = bad.find(d) + 3  # 改 TSTInfo 裡雜湊後面的一個 byte（序號／時間附近）
bad[i + 40] ^= 0x01
v4 = anchor.verify_response(bytes(bad), d, nonce)
assert not v4["ok"], v4
print("✓ 權杖內容被改會被抓到：", v4["problems"])
print("RFC 3161 測試全部通過")

bad = bytearray(tsr)
sig_tail = len(bad) - 5  # 簽章在結構最後面
bad[sig_tail] ^= 0xFF
v5 = anchor.verify_response(bytes(bad), d, nonce)
assert not v5["ok"] and any("簽章" in p for p in v5["problems"]), v5
print("✓ TSA 簽章被改會被抓到")
