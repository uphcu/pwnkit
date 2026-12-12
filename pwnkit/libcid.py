#!/usr/bin/env python3
"""libcid — libc 식별/검증 (leak 8바이트 → 베이스·오프셋 확정).

세 가지 모드:
  1) --libc PATH        문제가 libc.so.6 을 배포할 때: 오프셋을 직접 뽑고 leak과의 정합성 검사(네트워크 불필요)
  2) --symbol N=ADDR    leak만 있고 libc이 없을 때: libc.rip 조회 + 후보 간 교차 검증
  3) --offline          과거에 받아둔 libc DB(~/.cache/pwnkit/libc)에서 low-12bit 매칭

원리: libc 베이스는 페이지 정렬(4KB)이므로 `leak & 0xfff == symbol_offset & 0xfff`.
심볼 2개 이상이면 `base = leak - offset` 이 **완전히 동일**해야 한다 — 이걸로 후보를 거른다.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import struct
import urllib.error
import urllib.request

DEFAULT_DB = os.path.expanduser("~/.cache/pwnkit/libc")
LIBC_RIP = "https://libc.rip/api/find"
PAGE = 0x1000
# libc.rip 전용 키(로컬 심볼 테이블에는 없다)
PSEUDO_SYMBOLS = {"__libc_start_main_ret", "str_bin_sh"}


# ---------------------------------------------------------------- ELF 파싱
def _elf_header(data: bytes):
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise ValueError("ELF 가 아니다")
    cls = data[4]
    endian = "<" if data[5] == 1 else ">"
    if cls == 2:
        shoff, = struct.unpack_from(endian + "Q", data, 0x28)
        shentsize, shnum, shstrndx = struct.unpack_from(endian + "HHH", data, 0x3A)
    else:
        shoff, = struct.unpack_from(endian + "I", data, 0x20)
        shentsize, shnum, shstrndx = struct.unpack_from(endian + "HHH", data, 0x2E)
    return cls, endian, shoff, shentsize, shnum, shstrndx


def _sections(data: bytes):
    cls, endian, shoff, shentsize, shnum, shstrndx = _elf_header(data)
    raws = []
    for i in range(shnum):
        off = shoff + i * shentsize
        if cls == 2:
            name, typ, flags, addr, soff, size, link, info, align, ent = struct.unpack_from(
                endian + "IIQQQQIIQQ", data, off)
        else:
            name, typ, flags, addr, soff, size, link, info, align, ent = struct.unpack_from(
                endian + "IIIIIIIIII", data, off)
        raws.append(dict(name_off=name, type=typ, addr=addr, offset=soff,
                         size=size, link=link, entsize=ent))
    if not raws:
        return []
    stroff = raws[shstrndx]["offset"] if shstrndx < len(raws) else 0
    for s in raws:
        s["name"] = _cstr(data, stroff + s["name_off"])
    return raws


def _cstr(data: bytes, off: int) -> str:
    end = data.find(b"\x00", off)
    return data[off:end if end > 0 else off + 64].decode("latin-1", "replace")


def symbols(path: str) -> dict:
    """FUNC/OBJECT 심볼 이름 → vaddr. .dynsym 우선, .symtab 로 보충."""
    data = open(path, "rb").read()
    cls, endian, *_ = _elf_header(data)
    secs = _sections(data)
    out: dict[str, int] = {}
    for want in (".dynsym", ".symtab"):
        for s in secs:
            if s["name"] != want or not s["entsize"]:
                continue
            strtab = secs[s["link"]] if s["link"] < len(secs) else None
            if not strtab:
                continue
            n = s["size"] // s["entsize"]
            for i in range(n):
                off = s["offset"] + i * s["entsize"]
                if cls == 2:
                    st_name, st_info, _, st_shndx, st_value, _ = struct.unpack_from(
                        endian + "IBBHQQ", data, off)
                else:
                    st_name, st_value, _, st_info, _, st_shndx = struct.unpack_from(
                        endian + "IIIBBH", data, off)
                if not st_name or not st_value or st_shndx == 0:
                    continue
                if (st_info & 0xF) not in (1, 2):   # OBJECT, FUNC
                    continue
                name = _cstr(data, strtab["offset"] + st_name)
                out.setdefault(name, st_value)
    return out


def binsh_offset(path: str) -> int | None:
    """파일 내 b'/bin/sh\\x00' 위치를 vaddr 로 변환."""
    data = open(path, "rb").read()
    idx = data.find(b"/bin/sh\x00")
    if idx < 0:
        return None
    try:
        secs = _sections(data)
    except Exception:
        return None
    for s in secs:
        if s["size"] and s["offset"] <= idx < s["offset"] + s["size"]:
            return s["addr"] + (idx - s["offset"])
    return None


def libc_profile(path: str) -> dict:
    syms = symbols(path)
    keep = ("system", "puts", "printf", "read", "write", "gets", "malloc", "free",
            "__libc_start_main", "setcontext", "environ", "__free_hook", "str_bin_sh")
    prof = {k: syms[k] for k in keep if k in syms}
    sh = binsh_offset(path)
    if sh:
        prof["str_bin_sh"] = sh
    prof["__libc_start_main_ret"] = prof.get("__libc_start_main", 0) + 243 \
        if prof.get("__libc_start_main") else 0
    prof = {k: v for k, v in prof.items() if v}
    return prof


def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------- 판정
def _parse_addr(text: str) -> int:
    t = text.strip().lower()
    if t.startswith("0x"):
        return int(t, 16)
    try:
        return int(t, 16)          # 16진수 관례
    except ValueError:
        return int(t, 10)


def parse_leaks(items) -> dict:
    leaks = {}
    for it in items or []:
        if "=" not in it:
            raise SystemExit(f"--symbol 형식은 NAME=0xADDR: {it!r}")
        name, _, addr = it.partition("=")
        leaks[name.strip()] = _parse_addr(addr)
    return leaks


def evaluate(leaks: dict, prof: dict) -> dict:
    """주어진 libc 프로파일로 base 를 계산하고 정합성 판정."""
    known = {k: v for k, v in leaks.items() if prof.get(k)}
    unknown = [k for k in leaks if not prof.get(k)]
    bases = {k: leaks[k] - prof[k] for k in known}
    aligned = {k: (b % PAGE == 0) for k, b in bases.items()}
    uniq = sorted(set(bases.values()))
    ok = bool(known) and len(uniq) == 1 and all(aligned.values())
    return {"known": known, "unknown": unknown, "bases": bases,
            "aligned": aligned, "ok": ok, "base": uniq[0] if ok else None,
            "distinct_bases": uniq}


# ---------------------------------------------------------------- 온라인
def query_libc_rip(leaks: dict, timeout: float = 15.0) -> list:
    body = json.dumps({"symbols": {k: hex(v) for k, v in leaks.items()}}).encode()
    req = urllib.request.Request(LIBC_RIP, data=body,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode())


def _to_int(v):
    if isinstance(v, int):
        return v
    if isinstance(v, str):
        return int(v, 16) if v.lower().startswith("0x") else int(v, 0)
    return None


def filter_candidates(leaks: dict, cands: list) -> list:
    """각 후보에 대해 base 정합성 검사. 통과한 후보만 반환(정렬: 심볼 수 많은 순)."""
    good = []
    for c in cands:
        syms = c.get("symbols") or {}
        prof = {k: _to_int(v) for k, v in syms.items()}
        prof = {k: v for k, v in prof.items() if isinstance(v, int) and v}
        ev = evaluate(leaks, prof)
        if ev["ok"]:
            good.append({"id": c.get("id"), "base": ev["base"], "profile": prof,
                         "download_url": c.get("download_url"), "sha256": c.get("sha256"),
                         "matched": len(ev["known"])})
    good.sort(key=lambda x: (-x["matched"], x["id"] or ""))
    return good


# ---------------------------------------------------------------- 오프라인 DB
def db_load(db: str = DEFAULT_DB) -> list:
    idx = os.path.join(db, "index.json")
    if not os.path.isfile(idx):
        return []
    with open(idx) as f:
        data = json.load(f)
    return [{"id": k, **v} for k, v in data.items()]


def db_add(libc_path: str, ident: str, db: str = DEFAULT_DB, source: str = "local") -> dict:
    os.makedirs(os.path.join(db, ident), exist_ok=True)
    dst = os.path.join(db, ident, "libc.so.6")
    if os.path.abspath(libc_path) != os.path.abspath(dst):
        with open(libc_path, "rb") as f, open(dst, "wb") as g:
            g.write(f.read())
    prof = libc_profile(dst)
    digest = sha256(dst)
    idx_path = os.path.join(db, "index.json")
    data = {}
    if os.path.isfile(idx_path):
        with open(idx_path) as f:
            data = json.load(f)
    data[ident] = {"path": dst, "symbols": prof, "sha256": digest, "source": source}
    with open(idx_path, "w") as f:
        json.dump(data, f, indent=1)
    return data[ident]


def install(url: str, out_dir: str = ".", expect_sha256: str | None = None,
            db: str = DEFAULT_DB) -> str:
    dst = os.path.join(out_dir, "libc.so.6")
    os.makedirs(out_dir, exist_ok=True)
    with urllib.request.urlopen(url, timeout=60) as r, open(dst, "wb") as f:
        f.write(r.read())
    os.chmod(dst, 0o755)
    digest = sha256(dst)
    if expect_sha256 and digest != expect_sha256:
        raise SystemExit(f"sha256 불일치: {digest} != {expect_sha256}")
    ident = re.sub(r"[^A-Za-z0-9._+-]", "_", os.path.basename(url))[:80]
    db_add(dst, ident, db, source=url)
    return dst


def fmt_off(v) -> str:
    return f"0x{v:x}" if isinstance(v, int) else "-"