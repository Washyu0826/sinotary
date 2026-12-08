"""觀察者簽章器：TPM 硬體金鑰（Windows）、軟體 ECDSA、Ed25519。

三種簽章器輸出一致的格式，驗證端（Python 與瀏覽器 WebCrypto）都能處理：
  alg = "ecdsa-p256"：簽 SHA-256(message)，簽章為 IEEE P1363 r||s（64 bytes），公鑰為未壓縮點 0x04||X||Y
  alg = "ed25519"   ：簽 message 本身，公鑰為 32 bytes raw

TPM 版透過 Windows NCrypt API 使用「Microsoft Platform Crypto Provider」：
私鑰在 TPM 晶片內產生、不可匯出；同一套程式改用「Microsoft Software Key Storage Provider」
就是不經 TPM 的軟體金鑰（方便在沒有 TPM 的機器上測試）。
"""
from __future__ import annotations

import base64
import ctypes
import hashlib
import json
import os
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

from .paths import home_dir

KEY_NAME = "SiNotaryObserver"
TPM_PROVIDER = "Microsoft Platform Crypto Provider"
SW_PROVIDER = "Microsoft Software Key Storage Provider"


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


# ---------------------------------------------------------------- 驗證（跨平台）
def verify(alg: str, pub_b64: str, message: str, sig_b64: str) -> bool:
    try:
        pub, sig, msg = base64.b64decode(pub_b64), base64.b64decode(sig_b64), message.encode("utf-8")
        if alg == "ed25519":
            Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
            return True
        if alg == "ecdsa-p256":
            key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pub)
            if len(sig) != 64:
                return False
            der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
            key.verify(der, msg, ec.ECDSA(hashes.SHA256()))
            return True
    except (InvalidSignature, ValueError, TypeError):
        return False
    return False


def fingerprint(pub_b64: str) -> str:
    return hashlib.sha256(pub_b64.encode()).hexdigest()[:16]


# ---------------------------------------------------------------- 簽章器
class Signer:
    alg = ""
    provider = ""
    hardware = False

    def public_b64(self) -> str: ...
    def sign(self, message: str) -> str: ...

    def describe(self) -> dict:
        return {"alg": self.alg, "provider": self.provider, "hardware": self.hardware,
                "pubkey": self.public_b64(), "fingerprint": fingerprint(self.public_b64())}


class Ed25519Signer(Signer):
    alg, provider = "ed25519", "software-file"

    def __init__(self, path: Path):
        if path.exists():
            self.key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        else:
            self.key = Ed25519PrivateKey.generate()
            path.write_bytes(self.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                    serialization.NoEncryption()))
            try:
                path.chmod(0o600)
            except OSError:
                pass

    def public_b64(self) -> str:
        return _b64(self.key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))

    def sign(self, message: str) -> str:
        return _b64(self.key.sign(message.encode("utf-8")))


class SoftwareEcdsaSigner(Signer):
    """與 TPM 版輸出完全相同格式的軟體 ECDSA，用來在 Linux／沒有 TPM 的機器上測試整條驗證流程。"""
    alg, provider = "ecdsa-p256", "software-file"

    def __init__(self, path: Path):
        if path.exists():
            self.key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        else:
            self.key = ec.generate_private_key(ec.SECP256R1())
            path.write_bytes(self.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                    serialization.NoEncryption()))

    def public_b64(self) -> str:
        return _b64(self.key.public_key().public_bytes(serialization.Encoding.X962,
                                                       serialization.PublicFormat.UncompressedPoint))

    def sign(self, message: str) -> str:
        r, s = decode_dss_signature(self.key.sign(message.encode("utf-8"), ec.ECDSA(hashes.SHA256())))
        return _b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


class NCryptSigner(Signer):
    """Windows NCrypt（CNG）。provider=TPM_PROVIDER 時私鑰在 TPM 晶片內、不可匯出。"""
    alg = "ecdsa-p256"

    def __init__(self, provider_name: str = TPM_PROVIDER, key_name: str = KEY_NAME):
        if sys.platform != "win32":
            raise OSError("NCrypt 只在 Windows 上可用")
        from ctypes import wintypes
        self.provider = provider_name
        self.hardware = provider_name == TPM_PROVIDER
        self.nc = ctypes.WinDLL("ncrypt.dll")
        H = ctypes.c_size_t  # NCRYPT_HANDLE 是 ULONG_PTR
        self.H = H
        nc = self.nc
        nc.NCryptOpenStorageProvider.argtypes = [ctypes.POINTER(H), wintypes.LPCWSTR, wintypes.DWORD]
        nc.NCryptOpenKey.argtypes = [H, ctypes.POINTER(H), wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
        nc.NCryptCreatePersistedKey.argtypes = [H, ctypes.POINTER(H), wintypes.LPCWSTR, wintypes.LPCWSTR,
                                                wintypes.DWORD, wintypes.DWORD]
        nc.NCryptFinalizeKey.argtypes = [H, wintypes.DWORD]
        nc.NCryptSignHash.argtypes = [H, ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p,
                                      wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.DWORD]
        nc.NCryptExportKey.argtypes = [H, H, wintypes.LPCWSTR, ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD,
                                       ctypes.POINTER(wintypes.DWORD), wintypes.DWORD]
        for fn in ("NCryptOpenStorageProvider", "NCryptOpenKey", "NCryptCreatePersistedKey",
                   "NCryptFinalizeKey", "NCryptSignHash", "NCryptExportKey"):
            getattr(nc, fn).restype = ctypes.c_long
        self.prov, self.key = H(0), H(0)
        self._check(nc.NCryptOpenStorageProvider(ctypes.byref(self.prov), provider_name, 0), "OpenStorageProvider")
        st = nc.NCryptOpenKey(self.prov, ctypes.byref(self.key), key_name, 0, 0)
        if st != 0:  # NTE_BAD_KEYSET 等：金鑰不存在就建立
            self._check(nc.NCryptCreatePersistedKey(self.prov, ctypes.byref(self.key), "ECDSA_P256", key_name, 0, 0),
                        "CreatePersistedKey")
            self._check(nc.NCryptFinalizeKey(self.key, 0), "FinalizeKey")
        self._pub = self._export_public()

    @staticmethod
    def _check(status: int, where: str) -> None:
        if status != 0:
            raise OSError(f"NCrypt {where} 失敗：0x{status & 0xFFFFFFFF:08X}")

    def _export_public(self) -> str:
        from ctypes import wintypes
        size = wintypes.DWORD(0)
        self._check(self.nc.NCryptExportKey(self.key, 0, "ECCPUBLICBLOB", None, None, 0, ctypes.byref(size), 0),
                    "ExportKey(size)")
        buf = ctypes.create_string_buffer(size.value)
        self._check(self.nc.NCryptExportKey(self.key, 0, "ECCPUBLICBLOB", None, buf, size, ctypes.byref(size), 0),
                    "ExportKey")
        blob = buf.raw[: size.value]
        cb = int.from_bytes(blob[4:8], "little")  # BCRYPT_ECCKEY_BLOB: Magic(4) cbKey(4) X Y
        x, y = blob[8: 8 + cb], blob[8 + cb: 8 + 2 * cb]
        return _b64(b"\x04" + x + y)

    def public_b64(self) -> str:
        return self._pub

    def delete(self) -> None:
        """刪除這把持久化金鑰（sinotary doctor 用完測試金鑰時呼叫）。"""
        self.nc.NCryptDeleteKey.argtypes = [self.H, ctypes.c_ulong]
        self.nc.NCryptDeleteKey.restype = ctypes.c_long
        self._check(self.nc.NCryptDeleteKey(self.key, 0), "DeleteKey")
        self.key = self.H(0)

    def sign(self, message: str) -> str:
        from ctypes import wintypes
        digest = hashlib.sha256(message.encode("utf-8")).digest()
        hbuf = ctypes.create_string_buffer(digest, len(digest))
        size = wintypes.DWORD(0)
        self._check(self.nc.NCryptSignHash(self.key, None, hbuf, len(digest), None, 0, ctypes.byref(size), 0),
                    "SignHash(size)")
        out = ctypes.create_string_buffer(size.value)
        self._check(self.nc.NCryptSignHash(self.key, None, hbuf, len(digest), out, size, ctypes.byref(size), 0),
                    "SignHash")
        return _b64(out.raw[: size.value])  # NCrypt 的 ECDSA 簽章本身就是 r||s


# ---------------------------------------------------------------- 選擇
def _keys_dir() -> Path:
    d = home_dir() / "keys"
    d.mkdir(parents=True, exist_ok=True)
    return d


def load(mode: str | None = None) -> Signer:
    """mode：tpm／ncrypt-software／ecdsa／ed25519／auto（預設：Windows 先試 TPM，失敗退回軟體 ECDSA）。"""
    mode = (mode or os.environ.get("SINOTARY_SIGNER") or "auto").lower()
    cfg = _keys_dir() / "signer.json"
    if mode == "auto" and cfg.exists():
        mode = json.loads(cfg.read_text()).get("mode", "auto")
    errors = []
    order = {"auto": ["tpm", "ecdsa"] if sys.platform == "win32" else ["ecdsa"]}.get(mode, [mode])
    for m in order:
        try:
            if m == "tpm":
                s = NCryptSigner(TPM_PROVIDER)
            elif m == "ncrypt-software":
                s = NCryptSigner(SW_PROVIDER)
            elif m == "ecdsa":
                s = SoftwareEcdsaSigner(_keys_dir() / "observer_ecdsa_p256.pem")
            elif m == "ed25519":
                s = Ed25519Signer(_keys_dir() / "observer_ed25519.pem")
            else:
                raise ValueError(f"未知的簽章模式：{m}")
            if mode == "auto":
                cfg.write_text(json.dumps({"mode": m}))
            return s
        except Exception as e:  # 例如沒有 TPM、權限不足
            errors.append(f"{m}: {e}")
    raise RuntimeError("無法建立簽章器：" + "；".join(errors))
