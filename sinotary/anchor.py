"""外部錨定：RFC 3161 時間戳記。

觀察者簽的 checkpoint 只證明「持有這把金鑰的人簽過」。金鑰在 TPM 裡別人偷不走，
但金鑰的主人（或拿到 SYSTEM 權限的人）理論上可以事後重做一條鏈、再簽一次。
把 checkpoint 的雜湊送給公開的時間戳記機構（TSA），換回一張由 TSA 簽章的時間戳記權杖：
它證明「這個雜湊在 genTime 之前就已經存在」，連我們自己都沒辦法倒填。

送出去的只有一個 SHA-256 雜湊，不含任何紀錄內容。
"""
from __future__ import annotations

import base64
import hashlib
import os
import secrets
import urllib.request

from asn1crypto import algos, tsp, x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509 import load_der_x509_certificate

DEFAULT_TSA = os.environ.get("AW_TSA_URL", "https://freetsa.org/tsr")
HASHES = {"sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512, "sha1": hashes.SHA1}


def anchor_message(message: str) -> bytes:
    return hashlib.sha256(message.encode("utf-8")).digest()


def build_request(digest: bytes, nonce: int | None = None) -> tuple[bytes, int]:
    nonce = nonce if nonce is not None else secrets.randbits(63)
    req = tsp.TimeStampReq({
        "version": 1,
        "message_imprint": {"hash_algorithm": algos.DigestAlgorithm({"algorithm": "sha256"}),
                            "hashed_message": digest},
        "nonce": nonce,
        "cert_req": True,
    })
    return req.dump(), nonce


def request_timestamp(digest: bytes, url: str = DEFAULT_TSA, timeout: float = 15.0) -> bytes:
    body, nonce = build_request(digest)
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/timestamp-query"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        tsr = r.read()
    info = verify_response(tsr, digest, nonce)
    if not info["ok"]:
        raise ValueError("TSA 回應驗證失敗：" + "；".join(info["problems"]))
    return tsr


def verify_response(tsr: bytes, digest: bytes, nonce: int | None = None) -> dict:
    try:
        return _verify_response(tsr, digest, nonce)
    except Exception as e:  # asn1crypto 是延遲解析，壞掉的欄位到讀取時才會丟例外
        return {"ok": False, "problems": [f"權杖格式錯誤：{e!r}"[:300]], "gen_time": None, "tsa_subject": None,
                "tsa_cert_sha256": None, "serial": None, "policy": None}


def _verify_response(tsr: bytes, digest: bytes, nonce: int | None = None) -> dict:
    """驗證 TimeStampResp：狀態、雜湊、nonce、CMS 簽章（signed attributes 的 messageDigest 與簽章本身）。

    不驗證 TSA 憑證是否鏈到受信任的根憑證：回報憑證主體與指紋，由使用者決定是否信任這個 TSA。
    """
    problems: list[str] = []
    out = {"ok": False, "problems": problems, "gen_time": None, "tsa_subject": None, "tsa_cert_sha256": None,
           "serial": None, "policy": None}
    try:
        resp = tsp.TimeStampResp.load(tsr)
        status = resp["status"]["status"].native
        if status not in ("granted", "granted_with_mods"):
            problems.append(f"TSA 拒絕：{status}")
            return out
        token = resp["time_stamp_token"]
        signed = token["content"]
        tst_der = signed["encap_content_info"]["content"].parsed.dump()
        tst = tsp.TSTInfo.load(tst_der)
    except Exception as e:
        problems.append(f"無法解析：{e!r}")
        return out

    mi = tst["message_imprint"]
    if mi["hash_algorithm"]["algorithm"].native != "sha256" or mi["hashed_message"].native != digest:
        problems.append("時間戳記裡的雜湊和 checkpoint 不符")
    if nonce is not None and tst["nonce"].native != nonce:
        problems.append("nonce 不符（可能是重放的回應）")
    out.update(gen_time=tst["gen_time"].native.isoformat(), serial=tst["serial_number"].native,
               policy=tst["policy"].native)

    si = signed["signer_infos"][0]
    certs = [c.chosen for c in (signed["certificates"] or []) if isinstance(c.chosen, x509.Certificate)]
    sid = si["sid"]
    cert = None
    for c in certs:
        if sid.name == "issuer_and_serial_number":
            if c.serial_number == sid.chosen["serial_number"].native and c.issuer == sid.chosen["issuer"]:
                cert = c
        elif c.key_identifier == sid.chosen.native:
            cert = c
    if cert is None:
        problems.append("回應裡沒有簽章者憑證（請求時有要求 certReq）")
        return out
    out["tsa_subject"] = cert.subject.human_friendly
    out["tsa_cert_sha256"] = hashlib.sha256(cert.dump()).hexdigest()

    halg = si["digest_algorithm"]["algorithm"].native
    if halg not in HASHES:
        problems.append(f"不支援的雜湊演算法 {halg}")
        return out
    attrs = si["signed_attrs"]
    md = next((a["values"][0].native for a in attrs if a["type"].native == "message_digest"), None)
    h = hashes.Hash(HASHES[halg]())
    h.update(tst_der)
    if md != h.finalize():
        problems.append("signed attributes 的 messageDigest 和 TSTInfo 不符")
    raw_attrs = attrs.dump()
    signed_bytes = b"\x31" + raw_attrs[1:]  # 簽的是 SET OF（tag 0x31），不是欄位裡的 [0] IMPLICIT
    sig = si["signature"].native
    pub = load_der_x509_certificate(cert.dump()).public_key()
    try:
        if isinstance(pub, rsa.RSAPublicKey):
            sig_alg = si["signature_algorithm"]["algorithm"].native
            pad = (padding.PSS(padding.MGF1(HASHES[halg]()), padding.PSS.AUTO) if sig_alg == "rsassa_pss"
                   else padding.PKCS1v15())
            pub.verify(sig, signed_bytes, pad, HASHES[halg]())
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(sig, signed_bytes, ec.ECDSA(HASHES[halg]()))
        else:
            problems.append("不支援的 TSA 金鑰類型")
    except InvalidSignature:
        problems.append("TSA 簽章驗證失敗")
    out["ok"] = not problems
    return out


def verify_anchor_event(data: dict) -> dict:
    """驗證觀察者紀錄裡的 anchor 事件。"""
    try:
        tsr = base64.b64decode(data["tsr_b64"])
    except Exception:
        return {"ok": False, "problems": ["沒有時間戳記權杖"]}
    return verify_response(tsr, anchor_message(data.get("message", "")))
