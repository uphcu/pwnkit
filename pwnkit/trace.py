#!/usr/bin/env python3
"""L0.5 추적 계층 — gdb 정지점 1회 비용(실측 481ms)을 "명령 1개"로 묶는다.

pwn에서 진짜 병목은 CPU가 아니라 **가설 → 관측 왕복**이다. 수동 gdb 세션은
정지점마다 명령을 여러 번 치고, 그 사이에 컨텍스트를 잃는다. 여기서는 payload 1개를
넣고 크래시/브레이크 시점의 상태(레지스터·스택·힙·매핑·백트레이스)를 한 번에 뽑는다.

사용:
  python3 -m pwnkit trace case.yaml --payload-file p.bin
  python3 -m pwnkit trace case.yaml --payload-file p.bin --break '*main+0x120'
  python3 -m pwnkit trace case.yaml --payload-file p.bin --extra 'heap' --extra 'bins'
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from .target import ExecTarget, RoutingError, open_target

BASE_CMDS = [
    "set pagination off",
    "set confirm off",
    "set print elements 64",
    "set debuginfod enabled off",   # 심볼 없을 때 gdb 가 --args 로드 전에 실패하는 원인 제거
]

STOP_DUMP = [
    "info registers rip rsp rbp rax rbx rcx rdx rsi rdi",
    "bt 8",
    "x/12gx $rsp",
    "info proc mappings",
]


def _gdb_script(breaks: list[str], extra: list[str], deliver: str, payload: Path) -> str:
    """gdb 정지 시점마다 상태를 덤프한다.

    선형 스크립트로 짜면 표적이 정상 종료했을 때 `info registers` 가
    "no registers" 로 스크립트 전체를 중단시킨다(실측). python 훅으로 감싸
    각 명령 실패를 흡수한다.
    """
    extra_repr = ", ".join(repr(e) for e in extra)
    lines = list(BASE_CMDS)
    lines += [
        "python",
        "import gdb",
        f"_EXTRA = [{extra_repr}]",
        "def _try(c):",
        "    try:",
        "        gdb.execute(c, to_string=False)",
        "        return True",
        "    except Exception:",
        "        return False",
        "def _pk_dump(ev):",
        "    if not _try('info registers rip rsp rbp rax rbx rcx rdx rsi rdi'):",
        "        _try('info registers pc sp x0 x1 x2 x3 x29 x30')   # 비-x86 폴백",
        "    _try('bt 8')",
        "    if not _try('x/12gx $rsp'):",
        "        _try('x/12gx $sp')",
        "    _try('info proc mappings')",
        "    for c in _EXTRA:",
        "        _try(c)",
        "gdb.events.stop.connect(_pk_dump)",
        "end",
    ]
    for b in breaks:
        lines.append(f"break {b}")
    lines.append(f"run < {payload}" if deliver == "stdin" else "run")
    lines.append("quit")
    return "\n".join(lines) + "\n"


def trace(case, payload: bytes, breaks: list[str] | None = None,
          extra: list[str] | None = None, timeout: float = 30.0) -> dict:
    """payload 1회를 gdb 아래에서 실행하고 상태 요약을 돌려준다."""
    target = open_target(case)
    if not isinstance(target, ExecTarget):
        raise RoutingError("trace 는 로컬 exec 표적만 지원한다(원격은 probe/solve 사용)")
    if not shutil.which("gdb"):
        raise RoutingError("gdb 없음 — 네이티브 x86 머신(노트북)에서 실행하라")

    with tempfile.NamedTemporaryFile(prefix="pwnkit_trace_", delete=False) as f:
        f.write(payload)
        pfile = Path(f.name)

    # ExecTarget.run 과 동일한 배달 규칙 (argv 는 여기서 붙여야 한다)
    argv = list(target.argv)
    if target.delivery == "argv":
        argv.append(payload.decode("latin-1"))
    elif target.delivery == "file":
        argv = [a.replace("{payload}", str(pfile)) for a in argv]

    script = Path(tempfile.mkstemp(prefix="pwnkit_gdb_", suffix=".gdb")[1])
    script.write_text(_gdb_script(breaks or [], extra or [], target.delivery, pfile))

    env = {**os.environ, **target.env, "DEBUGINFOD_URLS": ""}
    gargv = ["gdb", "-batch", "-q", "-x", str(script), "--args", *argv]
    t0 = time.perf_counter()
    try:
        p = subprocess.run(gargv, capture_output=True, timeout=timeout,
                           cwd=target.cwd, env=env)
        out = (p.stdout + p.stderr).decode("utf-8", "replace")
        rc = p.returncode
    except subprocess.TimeoutExpired as e:
        out = ((e.stdout or b"") + (e.stderr or b"")).decode("utf-8", "replace")
        rc = -9
    finally:
        pfile.unlink(missing_ok=True)
        script.unlink(missing_ok=True)
    return {"rc": rc, "output": out, "ms": (time.perf_counter() - t0) * 1000,
            "argv": target.argv, "delivery": target.delivery}


REG_RE = re.compile(r"^(rip|rsp|rbp|rax|rbx|rcx|rdx|rsi|rdi)\s+(0x[0-9a-f]+)", re.M)


def summarize(res: dict) -> dict:
    """gdb 출력에서 의사결정에 필요한 것만 뽑는다."""
    out = res["output"]
    regs = dict(REG_RE.findall(out))
    sig = None
    m = re.search(r"Program received signal (SIG\w+)", out)
    if m:
        sig = m.group(1)
    frame0 = ""
    for line in out.splitlines():
        if line.startswith("#0"):
            frame0 = line.strip()
            break
    heap_lines = [ln.strip() for ln in out.splitlines() if ln.startswith("Chunk")]
    return {"signal": sig, "regs": regs, "frame0": frame0, "heap_chunks": len(heap_lines),
            "ms": res["ms"], "empty": not out.strip()}