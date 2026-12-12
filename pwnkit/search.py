#!/usr/bin/env python3
"""L2 탐색 계층 — payload 제너레이터만 제공한다(실행·판정은 상위 계층).

종류:
  brute     알파벳 × 길이 전수
  wordlist  한 줄에 하나
  ints      정수 범위(포맷 지정)
  single    고정 payload
  callback  파이썬 모듈:함수 (커스텀)
  greedy    CLI 가 metric 을 쓰는 접두 확장(여기선 후보 생성만)
"""
from __future__ import annotations

import importlib
import string

ALPHABETS = {
    "hex": "0123456789abcdef",
    "HEX": "0123456789ABCDEF",
    "digit": string.digits,
    "alpha": string.ascii_lowercase,
    "alnum": string.digits + string.ascii_lowercase,
    "raw": "".join(chr(i) for i in range(256)),
}


def _alphabet(spec) -> str:
    if isinstance(spec, str) and spec in ALPHABETS:
        return ALPHABETS[spec]
    if isinstance(spec, str):
        return spec
    raise ValueError(f"alphabet 지정 오류: {spec!r}")


def brute(alphabet="hex", min_len=1, max_len=4, prefix=b"", suffix=b""):
    alpha = _alphabet(alphabet).encode("latin-1")
    for length in range(int(min_len), int(max_len) + 1):
        idx = [0] * length
        while True:
            yield prefix + bytes(alpha[i] for i in idx) + suffix
            pos = length - 1
            while pos >= 0:
                idx[pos] += 1
                if idx[pos] < len(alpha):
                    break
                idx[pos] = 0
                pos -= 1
            if pos < 0:
                break


def brute_space(alphabet="hex", min_len=1, max_len=4) -> int:
    n = len(_alphabet(alphabet))
    return sum(n ** length for length in range(int(min_len), int(max_len) + 1))


def wordlist(path: str, strip=True):
    with open(path, "rb") as f:
        for line in f:
            yield line.strip() if strip else line.rstrip(b"\n")


def ints(start, stop, step=1, fmt="{i}", prefix=b"", suffix=b""):
    for i in range(int(start), int(stop), int(step)):
        yield prefix + fmt.format(i=i).encode() + suffix


def single(payload=b"", payload_file=None):
    if payload_file:
        with open(payload_file, "rb") as f:
            yield f.read()
        return
    yield payload.encode() if isinstance(payload, str) else payload


def callback(target: str):
    mod, _, fn = target.partition(":")
    if not fn:
        raise ValueError("callback 은 'module:function' 형식")
    fn = getattr(importlib.import_module(mod), fn)
    yield from fn()


def greedy_candidates(prefix: bytes, alphabet="hex") -> list[bytes]:
    return [prefix + bytes([c]) for c in _alphabet(alphabet).encode("latin-1")]


def generators(spec: dict):
    """config.search -> (iterator, space_size|None)"""
    kind = (spec.get("kind") or "single").lower()
    if kind == "brute":
        kw = dict(alphabet=spec.get("alphabet", "hex"),
                  min_len=spec.get("min_len", 1),
                  max_len=spec.get("max_len", 4),
                  prefix=_b(spec.get("prefix")),
                  suffix=_b(spec.get("suffix")))
        return brute(**kw), brute_space(kw["alphabet"], kw["min_len"], kw["max_len"])
    if kind == "wordlist":
        return wordlist(spec["path"], spec.get("strip", True)), None
    if kind in ("ints", "range"):
        it = ints(spec.get("start", 0), spec.get("stop", 10),
                  spec.get("step", 1), spec.get("fmt", "{i}"),
                  _b(spec.get("prefix")), _b(spec.get("suffix")))
        space = max(0, (int(spec.get("stop", 10)) - int(spec.get("start", 0)))
                    // max(1, int(spec.get("step", 1))))
        return it, space
    if kind == "single":
        return single(_b(spec.get("payload")), spec.get("payload_file")), 1
    if kind == "callback":
        return callback(spec["target"]), None
    if kind == "greedy":
        return None, None  # CLI 가 처리
    raise ValueError(f"unknown search kind: {kind}")


def _b(v) -> bytes:
    if v is None:
        return b""
    return v.encode() if isinstance(v, str) else v