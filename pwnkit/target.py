#!/usr/bin/env python3
"""L0 실행 계층 — 모든 어댑터가 같은 run(payload) -> Result 인터페이스를 갖는다.

라우팅 원칙:
  * arch 불일치 + qemu 없음 => RoutingError (조용한 폴백 금지)
  * 어느 어댑터로 갔는지 Result.adapter / describe() 로 항상 노출
"""
from __future__ import annotations

import os
import platform
import select
import shutil
import socket
import struct
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

ELF_MACHINE = {3: "i386", 8: "mips", 40: "arm", 62: "x86_64", 183: "aarch64", 243: "riscv64"}


class RoutingError(RuntimeError):
    pass


@dataclass
class Result:
    rc: int
    out: bytes
    err: bytes
    ms: float
    adapter: str
    timed_out: bool = False

    @property
    def signal(self) -> int | None:
        return -self.rc if self.rc < 0 else None

    def text(self) -> str:
        return (self.out + self.err).decode("utf-8", "replace")

    def summary(self, limit: int = 120) -> str:
        body = " ".join(self.text().split())[:limit]
        flags = []
        if self.timed_out:
            flags.append("TIMEOUT")
        if self.signal:
            flags.append(f"signal={self.signal}")
        tag = ("[" + ",".join(flags) + "]") if flags else ""
        return f"{self.adapter} rc={self.rc}{tag} {self.ms:.1f}ms {body!r}"


def host_arch() -> str:
    m = platform.machine().lower()
    return {"amd64": "x86_64", "arm64": "aarch64"}.get(m, m)


def elf_arch(path: str) -> str | None:
    try:
        with open(path, "rb") as f:
            head = f.read(20)
    except OSError:
        return None
    if len(head) < 20 or head[:4] != b"\x7fELF":
        return None
    endian = "<" if head[5] == 1 else ">"
    (machine,) = struct.unpack(endian + "H", head[18:20])
    return ELF_MACHINE.get(machine)


def _decode_argv(payload: bytes) -> str:
    if b"\x00" in payload:
        raise ValueError("argv 배달은 NUL 바이트를 담을 수 없다 — delivery: stdin 또는 file 을 써라")
    return os.fsdecode(payload)


class ExecTarget:
    """argv / stdin / file 배달 로컬 실행. qemu·d8·sim 어댑터의 기반."""

    def __init__(self, argv, delivery="argv", cwd=None, env=None, name="exec", timeout=2.0):
        self.argv = list(argv)
        self.delivery = delivery
        self.cwd = cwd
        self.env = env or {}
        self.name = name
        self.timeout = timeout

    def describe(self):
        return f"{self.name}: {' '.join(self.argv)} (delivery={self.delivery})"

    def run(self, payload: bytes, timeout: float | None = None) -> Result:
        t0 = time.perf_counter()
        argv = list(self.argv)
        stdin = None
        tmp = None
        try:
            if self.delivery == "argv":
                argv.append(_decode_argv(payload))
            elif self.delivery == "stdin":
                stdin = payload
            elif self.delivery == "file":
                fd, tmp = tempfile.mkstemp(prefix="pwnkit_")
                with os.fdopen(fd, "wb") as f:
                    f.write(payload)
                argv = [a.replace("{payload}", tmp) for a in argv]
            else:
                raise ValueError(f"unknown delivery: {self.delivery}")

            proc = subprocess.run(
                argv,
                input=stdin,
                capture_output=True,
                timeout=timeout or self.timeout,
                cwd=self.cwd,
                env={**os.environ, **self.env},
            )
            return Result(proc.returncode, proc.stdout, proc.stderr,
                          (time.perf_counter() - t0) * 1000, self.name)
        except subprocess.TimeoutExpired as e:
            return Result(-9, e.stdout or b"", e.stderr or b"",
                          (time.perf_counter() - t0) * 1000, self.name, True)
        finally:
            if tmp and os.path.exists(tmp):
                os.unlink(tmp)


class RemoteTarget:
    """TCP 서비스. payload 전송 후 SHUT_WR(기본) → EOF/마감까지 읽는다."""

    def __init__(self, host, port, newline=False, shutdown_write=True,
                 settle=0.35, name="remote", timeout=3.0):
        self.host, self.port = host, int(port)
        self.newline = newline
        self.shutdown_write = shutdown_write
        self.settle = settle
        self.name = name
        self.timeout = timeout

    def describe(self):
        return (f"{self.name}: {self.host}:{self.port} "
                f"(shutdown_write={self.shutdown_write}, newline={self.newline})")

    def run(self, payload: bytes, timeout: float | None = None) -> Result:
        timeout = timeout or self.timeout
        t0 = time.perf_counter()
        buf = b""
        try:
            sock = socket.create_connection((self.host, self.port), timeout=timeout)
        except OSError as e:
            return Result(-1, b"", str(e).encode(),
                          (time.perf_counter() - t0) * 1000, self.name, True)
        deadline = time.time() + timeout
        with sock:
            try:
                sock.sendall(payload + (b"\n" if self.newline else b""))
                if self.shutdown_write:
                    sock.shutdown(socket.SHUT_WR)
            except OSError as e:
                return Result(-1, buf, str(e).encode(),
                              (time.perf_counter() - t0) * 1000, self.name, True)
            last = time.time()
            while True:
                remain = deadline - time.time()
                if remain <= 0:
                    return Result(-9, buf, b"", (time.perf_counter() - t0) * 1000,
                                  self.name, True)
                sock.settimeout(min(remain, self.settle))
                try:
                    chunk = sock.recv(65536)
                except socket.timeout:
                    # settle 시간만큼 조용하면 응답 끝으로 본다(서버가 연결을 안 닫는 경우)
                    if time.time() - last >= self.settle:
                        break
                    continue
                if not chunk:
                    break
                buf += chunk
                last = time.time()
        return Result(0, buf, b"", (time.perf_counter() - t0) * 1000, self.name)


class ReuseTarget:
    """한 연결(프로세스/소켓)로 여러 payload 를 주고받는다.

    실측(2026-11-08, 노트북 x86): 시도당 0.19ms vs 1회용 3.65ms → **19배**.
    3바이트(16.7M) 브루트가 17시간 → 54분으로 바뀐다. 즉 "불가능"이 "가능"이 된다.
    """

    def __init__(self, base, settle: float = 0.05, timeout: float = 2.0, newline: bool = True,
                 gap: float = 0.002):
        self.base = base
        self.settle = settle
        self.gap = gap
        self.timeout = timeout
        self.newline = newline
        self.name = f"{base.name}+reuse"
        self.dead = True
        self._proc = None
        self._sock = None

    # --- 수명 ---
    def start(self):
        b = self.base
        if isinstance(b, ExecTarget):
            if b.delivery != "stdin":
                raise RoutingError("재사용 모드는 delivery=stdin 표적에만 적용된다 "
                                   f"(현재 {b.delivery}). argv/file 은 시도마다 새 프로세스가 필요하다.")
            self._proc = subprocess.Popen(
                list(b.argv), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, cwd=b.cwd, env={**os.environ, **b.env}, bufsize=0)
        elif isinstance(b, RemoteTarget):
            self._sock = socket.create_connection((b.host, b.port), timeout=self.timeout)
        else:
            raise RoutingError(f"재사용 미지원 어댑터: {type(b).__name__}")
        self.dead = False
        return self

    def close(self):
        self.dead = True
        for h in (self._proc, self._sock):
            if h is None:
                continue
            try:
                h.kill() if isinstance(h, subprocess.Popen) else h.close()
            except Exception:
                pass
            try:
                h.close() if isinstance(h, subprocess.Popen) else None
            except Exception:
                pass
        self._proc = self._sock = None

    def describe(self):
        return f"{self.base.describe()} (reuse, settle={self.settle}s)"

    # --- IO ---
    def _fd(self):
        return self._proc.stdout if self._proc is not None else self._sock

    def _read_until_quiet(self, deadline: float) -> bytes:
        """첫 바이트는 deadline 까지 기다리고, 이후는 개행 또는 gap(2ms)에서 끊는다.

        settle 을 그대로 쓰면 시도마다 settle 만큼 지연돼 재사용 이득이 사라진다(실측 50ms).
        """
        out = b""
        fd = self._fd()
        first = True
        while True:
            remain = deadline - time.time()
            if remain <= 0:
                break
            try:
                r, _, _ = select.select([fd], [], [], remain if first else min(self.gap, remain))
            except (OSError, ValueError):
                break
            if not r:
                break
            try:
                chunk = (os.read(fd.fileno(), 65536) if self._proc is not None
                         else self._sock.recv(65536))
            except OSError:
                break
            if not chunk:      # EOF → 표적이 끝났다
                break
            out += chunk
            first = False
            if self.newline and b"\n" in out:
                break
        return out

    def _alive(self) -> bool:
        if self._proc is not None:
            return self._proc.poll() is None
        return self._sock is not None

    def run(self, payload: bytes, timeout: float | None = None) -> Result:
        if self.dead:
            raise RoutingError("이미 종료된 재사용 세션 — start() 로 다시 열어라")
        timeout = timeout or self.timeout
        t0 = time.perf_counter()
        data = payload + (b"\n" if self.newline else b"")
        try:
            if self._proc is not None:
                self._proc.stdin.write(data)
                self._proc.stdin.flush()
            else:
                self._sock.sendall(data)
        except OSError as e:
            self.dead = True
            return Result(-1, b"", str(e).encode(), (time.perf_counter() - t0) * 1000,
                          self.name, True)
        out = self._read_until_quiet(time.time() + timeout)
        if not out and not self._alive():
            self.dead = True
        rc = 0
        if self._proc is not None and self._proc.poll() is not None:
            rc = self._proc.returncode
            self.dead = True
        return Result(rc, out, b"", (time.perf_counter() - t0) * 1000, self.name,
                      bool(self.dead and out == b""))


def detect_reuse(target, payload: bytes = b"probe", trials: int = 8,
                 settle: float = 0.05, timeout: float = 1.5) -> dict:
    """표적이 한 연결로 시도를 재사용하는지 판정. 브루트 착수 전 필수 확인."""
    info = {"ok": False, "ms_per_try": None, "reason": "", "responses": 0}
    try:
        rt = ReuseTarget(target, settle=settle, timeout=timeout).start()
    except RoutingError as e:
        info["reason"] = str(e)
        return info
    try:
        first = rt.run(payload)      # 워밍업 — 첫 시도는 페이지폴트/에뮬레이터 콜드스타트로 느리다
        if rt.dead:
            info["reason"] = "1회 시도 후 종료 — 시도마다 새 프로세스/연결 필요"
            return info
        total = first.out
        n, t0 = 0, time.perf_counter()
        for i in range(trials):
            r = rt.run(payload)
            n += 1
            total += r.out
            if rt.dead:
                info["reason"] = f"{i + 2}회째에 종료 — 재사용 불가"
                n = 1
                break
        dt = time.perf_counter() - t0
        info["responses"] = n + 1
        if n >= 2 and not rt.dead:
            info.update(ok=True, ms_per_try=dt / n * 1000,
                        reason=f"{n + 1}회 연속 시도 수용")
            if not total:
                info["reason"] += " · 응답 없음(오라클 확인 필요)"
        elif n == 1 and not info["reason"]:
            info["reason"] = "판정 불가(2회째 응답 없음)"
    finally:
        rt.close()
    return info


def bench_reuse(target, payload: bytes = b"probe", n: int = 200,
                settle: float = 0.05, timeout: float = 2.0) -> dict:
    """재사용 세션에서의 시도당 비용 측정."""
    rt = ReuseTarget(target, settle=settle, timeout=timeout).start()
    try:
        rt.run(payload)
        t0 = time.perf_counter()
        for _ in range(n):
            if rt.dead:
                break
            rt.run(payload)
        dt = time.perf_counter() - t0
    finally:
        rt.close()
    return {"n": n, "seconds": dt, "ms_per_run": dt / n * 1000,
            "runs_per_s": n / dt if dt else float("inf")}


def scan_reuse(target, payloads, settle: float = 0.05, timeout: float = 2.0):
    """재사용 세션으로 후보를 순차 소비. 세션이 죽으면 자동 재기동(비용만 지불)."""
    rt = ReuseTarget(target, settle=settle, timeout=timeout).start()
    try:
        for p in payloads:
            if rt.dead:
                rt.close()
                rt = ReuseTarget(target, settle=settle, timeout=timeout).start()
            yield p, rt.run(p)
    finally:
        rt.close()


def _qemu_for(arch: str) -> str | None:
    for cand in (f"qemu-{arch}-static", f"qemu-{arch}"):
        if shutil.which(cand):
            return cand
    return None


def open_target(case) -> ExecTarget | RemoteTarget:
    a = dict(case.adapter or {})
    kind = (a.get("kind") or "auto").lower()

    if kind in ("remote", "tcp"):
        if not a.get("host"):
            raise RoutingError("remote 어댑터에 host/port 가 없다")
        return RemoteTarget(a["host"], a["port"], newline=a.get("newline", False),
                            shutdown_write=a.get("shutdown_write", True),
                            settle=a.get("settle", 0.35),
                            timeout=a.get("timeout", 3.0))

    if kind in ("exec", "qemu", "d8", "sim", "auto"):
        path = a.get("path")
        if kind == "auto" and not path and not a.get("argv"):
            raise RoutingError("auto 라우팅: adapter.path 또는 adapter.argv 가 필요하다")
        if kind == "auto":
            if path:
                tarch = elf_arch(path)
                harch = host_arch()
                if tarch and tarch != harch:
                    qemu = _qemu_for(tarch)
                    if not qemu:
                        raise RoutingError(
                            f"표적 arch={tarch}, 호스트 arch={harch} → qemu-{tarch}(-static) 없음. "
                            f"네이티브 x86 머신/역터널로 라우팅하거나 qemu9 정적 바이너리를 설치하라.")
                    kind = "qemu"
                else:
                    kind = "exec"
            else:
                kind = "exec"

        argv = a.get("argv")
        if argv:
            argv = [_arg(x, path) for x in argv]
        else:
            argv = [path]
        delivery = a.get("delivery", "argv")
        timeout = a.get("timeout", 2.0)

        if kind == "d8":
            argv = a.get("argv") or ["d8", "--allow-natives-syntax", "{payload}"]
            argv = [_arg(x, path) for x in argv]
            delivery = a.get("delivery", "file")
            timeout = a.get("timeout", 20.0)
            return ExecTarget(argv, delivery, cwd=a.get("cwd"), env=a.get("env"),
                              name="d8", timeout=timeout)

        if kind == "qemu":
            tarch = a.get("arch") or elf_arch(path)
            qemu = _qemu_for(tarch)
            if not qemu:
                raise RoutingError(f"qemu-{tarch} 없음")
            return ExecTarget([qemu, *argv], delivery, cwd=a.get("cwd"), env=a.get("env"),
                              name=f"qemu-{tarch}", timeout=timeout)

        name = "sim" if kind == "sim" else "exec"
        return ExecTarget(argv, delivery, cwd=a.get("cwd"), env=a.get("env"),
                          name=name, timeout=timeout)

    raise RoutingError(f"unknown adapter kind: {kind}")


def _arg(token: str, path: str | None) -> str:
    return token.replace("{path}", path or "")


def run_many(target, payloads, jobs: int = 4, timeout: float | None = None):
    """병렬 실행. 순서는 입력 순서를 유지한다."""
    payloads = list(payloads)
    if jobs <= 1 or len(payloads) <= 1:
        return [target.run(p, timeout) for p in payloads]
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        return list(pool.map(lambda p: target.run(p, timeout), payloads))


def benchmark(target, payload: bytes = b"", n: int = 50, timeout: float | None = None) -> dict:
    """처리율 측정 — 탐색 착수 전 feasibility 계산의 입력."""
    target.run(payload, timeout)  # warmup
    t0 = time.perf_counter()
    run_many(target, [payload] * n, jobs=1, timeout=timeout)
    dt = time.perf_counter() - t0
    runs_per_s = n / dt if dt else float("inf")
    return {"n": n, "seconds": dt, "ms_per_run": dt / n * 1000, "runs_per_s": runs_per_s}


def disable_core_dumps() -> bool:
    """자식 프로세스가 코어를 쓰지 않게 한다(크래시 브루트가 수십 배 빨라진다).

    부모의 RLIMIT_CORE 를 0으로 내리면 자식이 상속한다 — preexec_fn(스레드 fork)보다 안전하다.
    """
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        return True
    except Exception:
        return False


def _human(seconds: float) -> str:
    if seconds == float("inf"):
        return "∞"
    for unit, div in (("d", 86400), ("h", 3600), ("m", 60)):
        if seconds >= div:
            return f"{seconds / div:.1f}{unit}"
    return f"{seconds:.1f}s"


def feasible(space: int, runs_per_s: float, budget_min: float) -> dict:
    need_s = space / runs_per_s if runs_per_s else float("inf")
    budget_s = budget_min * 60
    return {"space": space, "need_s": need_s, "budget_s": budget_s,
            "ok": need_s <= budget_s, "need_human": _human(need_s)}