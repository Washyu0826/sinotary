"""示範／測試用的本機 RFC 3161 時間戳記伺服器（TSA）。

正式使用時觀察者會送到公開 TSA（預設 https://freetsa.org/tsr，可用 AW_TSA_URL 改）。
沙箱或離線 demo 連不到外部時，用這個本機 TSA 走完全一樣的協定與驗證流程。
憑證是啟動時臨時產生的自簽憑證，不具公信力。

用法：python local_tsa.py [port]（預設 8791）
"""
import datetime
import hashlib
import secrets
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from asn1crypto import algos, cms, core, tsp, x509 as ax509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def make_tsa():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SiNotary Demo TSA (local, untrusted)")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), critical=True)
            .sign(key, hashes.SHA256()))
    return key, ax509.Certificate.load(cert.public_bytes(serialization.Encoding.DER))


KEY, CERT = make_tsa()


def respond(req_der: bytes) -> bytes:
    req = tsp.TimeStampReq.load(req_der)
    tst = tsp.TSTInfo({
        "version": 1, "policy": "1.3.6.1.4.1.99999.1",
        "message_imprint": req["message_imprint"], "serial_number": secrets.randbits(64),
        "gen_time": datetime.datetime.now(datetime.timezone.utc), "nonce": req["nonce"].native,
    })
    tst_der = tst.dump()
    attrs = cms.CMSAttributes([
        cms.CMSAttribute({"type": "content_type", "values": ["tst_info"]}),
        cms.CMSAttribute({"type": "message_digest", "values": [hashlib.sha256(tst_der).digest()]}),
    ])
    sig = KEY.sign(attrs.dump(), padding.PKCS1v15(), hashes.SHA256())
    signer = cms.SignerInfo({
        "version": "v1",
        "sid": cms.SignerIdentifier({"issuer_and_serial_number": cms.IssuerAndSerialNumber(
            {"issuer": CERT.issuer, "serial_number": CERT.serial_number})}),
        "digest_algorithm": algos.DigestAlgorithm({"algorithm": "sha256"}),
        "signed_attrs": attrs,
        "signature_algorithm": algos.SignedDigestAlgorithm({"algorithm": "rsassa_pkcs1v15"}),
        "signature": sig,
    })
    sd = cms.SignedData({
        "version": "v3", "digest_algorithms": [algos.DigestAlgorithm({"algorithm": "sha256"})],
        "encap_content_info": {"content_type": "tst_info", "content": core.ParsableOctetString(tst_der)},
        "certificates": [CERT] if req["cert_req"].native else [],
        "signer_infos": [signer],
    })
    return tsp.TimeStampResp({"status": {"status": "granted"},
                              "time_stamp_token": cms.ContentInfo({"content_type": "signed_data",
                                                                   "content": sd})}).dump()


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = respond(self.rfile.read(int(self.headers.get("content-length") or 0)))
        self.send_response(200)
        self.send_header("content-type", "application/timestamp-reply")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8791
    ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
