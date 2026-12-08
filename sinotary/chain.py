"""Append-only 雜湊鏈（JSONL）。

每一行是一筆紀錄：
    {"seq": n, "ts": 毫秒整數, "kind": "...", "data": {...}, "prev": 前一筆 hash, "hash": 本筆 hash}
hash = SHA-256( canonical_json(紀錄去掉 "hash" 欄位) )

canonical_json 的規則刻意設計成瀏覽器端（viewer）也能用 JSON.stringify 重現：
鍵排序、無空白、不跳脫非 ASCII、所有數字都是整數（浮點數一律轉成字串）。
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any, Iterator

GENESIS = "0" * 64
MAX_STR = 4000  # 單一字串欄位保留的最大長度，其餘只留雜湊


def now_ms() -> int:
    return int(time.time() * 1000)


def normalize(value: Any, _depth: int = 0) -> Any:
    """把任意 JSON 值轉成「可跨語言穩定雜湊」的形式。"""
    if _depth > 12:
        return {"_truncated_depth": True}
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        # JS 只能精確表示 2^53 以內的整數
        if abs(value) > 2**53 - 1:
            return str(value)
        return value
    if isinstance(value, float):
        return repr(value)
    if isinstance(value, str):
        if len(value) > MAX_STR:
            return {
                "_truncated": True,
                "preview": value[:MAX_STR],
                "length": len(value),
                "sha256": hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest(),
            }
        return value
    if isinstance(value, dict):
        return {str(k): normalize(v, _depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        items = list(value)
        out = [normalize(v, _depth + 1) for v in items[:200]]
        if len(items) > 200:
            out.append({"_truncated_items": len(items) - 200})
        return out
    return str(value)


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def record_hash(rec: dict) -> str:
    body = {k: v for k, v in rec.items() if k != "hash"}
    return hashlib.sha256(canonical(body).encode("utf-8")).hexdigest()


class FileLock:
    """簡單的跨平台檔案鎖（以 O_EXCL 建立鎖檔），給同時觸發的 hook 用。"""

    def __init__(self, path: Path, timeout: float = 5.0, stale: float = 10.0):
        self.path = Path(str(path) + ".lock")
        self.timeout, self.stale = timeout, stale
        self.fd: int | None = None

    def __enter__(self):
        deadline = time.time() + self.timeout
        while True:
            try:
                self.fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                return self
            except FileExistsError:
                try:
                    if time.time() - self.path.stat().st_mtime > self.stale:
                        self.path.unlink(missing_ok=True)
                        continue
                except FileNotFoundError:
                    continue
                if time.time() > deadline:
                    raise TimeoutError(f"無法取得鎖：{self.path}")
                time.sleep(0.01)

    def __exit__(self, *exc):
        if self.fd is not None:
            os.close(self.fd)
        self.path.unlink(missing_ok=True)


def _read_last_line(path: Path) -> str | None:
    if not path.exists():
        return None
    with open(path, "rb") as f:
        f.seek(0, os.SEEK_END)
        size = f.tell()
        if size == 0:
            return None
        block = min(size, 256 * 1024)
        f.seek(size - block)
        data = f.read(block)
    lines = [ln for ln in data.split(b"\n") if ln.strip()]
    return lines[-1].decode("utf-8") if lines else None


def head(path: Path) -> tuple[int, str]:
    """回傳 (最後一筆 seq, 最後一筆 hash)；空鏈回傳 (-1, GENESIS)。"""
    last = _read_last_line(path)
    if not last:
        return -1, GENESIS
    try:
        rec = json.loads(last)
        return int(rec["seq"]), str(rec["hash"])
    except Exception:
        return -1, GENESIS


def append(path: Path, kind: str, data: dict, ts: int | None = None) -> dict:
    path.parent.mkdir(parents=True, exist_ok=True)
    with FileLock(path):
        seq, prev = head(path)
        rec = {
            "seq": seq + 1,
            "ts": ts if ts is not None else now_ms(),
            "kind": kind,
            "data": normalize(data),
            "prev": prev,
        }
        rec["hash"] = record_hash(rec)
        with open(path, "a", encoding="utf-8", newline="\n") as f:
            f.write(canonical(rec) + "\n")
            f.flush()
            os.fsync(f.fileno())
    return rec


def read(path: Path) -> list[dict]:
    if not Path(path).exists():
        return []
    out = []
    with open(path, encoding="utf-8") as f:
        for i, line in enumerate(f):
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                out.append({"_corrupt_line": i, "raw": line[:200]})
    return out


def iter_records(path: Path) -> Iterator[dict]:
    yield from read(path)


def verify(records: list[dict]) -> dict:
    """檢查雜湊鏈：每筆 hash 正確、prev 銜接、seq 連續。"""
    problems = []
    prev = GENESIS
    expected_seq = 0
    for idx, rec in enumerate(records):
        if "_corrupt_line" in rec:
            problems.append({"index": idx, "type": "corrupt_line"})
            continue
        if rec.get("seq") != expected_seq:
            problems.append({"index": idx, "type": "seq_gap", "expected": expected_seq, "got": rec.get("seq")})
        if rec.get("prev") != prev:
            problems.append({"index": idx, "type": "broken_link", "seq": rec.get("seq")})
        if record_hash(rec) != rec.get("hash"):
            problems.append({"index": idx, "type": "hash_mismatch", "seq": rec.get("seq")})
        prev = rec.get("hash", "")
        expected_seq = (rec.get("seq") if isinstance(rec.get("seq"), int) else expected_seq) + 1
    return {
        "ok": not problems,
        "count": len(records),
        "head": prev if records else GENESIS,
        "problems": problems,
    }
