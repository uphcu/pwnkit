#!/usr/bin/env python3
"""pwnkit CLI — probe / run / bench / solve / stats.

사용:
  python3 -m pwnkit probe cases/x/case.yaml
  python3 -m pwnkit run   cases/x/case.yaml --payload 'abc'
  python3 -m pwnkit bench cases/x/case.yaml -n 100
  python3 -m pwnkit solve cases/x/case.yaml --jobs 4
  python3 -m pwnkit stats cases/x/case.yaml
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import uuid
import os
import sys
import time
import urllib.error

from .config import load_case
from .ledger import Ledger
from .oracle import judge, metric, positive_control, validate_spec
from .search import generators, greedy_candidates
from .target import (benchmark, bench_reuse, detect_reuse, disable_core_dumps,
                     feasible, open_target, run_many, scan_reuse)
from .trace import summarize, trace

BATCH = 64


def _p(msg):
    print(msg, flush=True)


def _open(case):
    target = open_target(case)
    _p(f"[adapter] {target.describe()}")
    return target


def cmd_probe(args):
    case = load_case(args.case)
    if not case.control:
        _p('[control] FAIL: control 미정의 → probe 중단')
        return 3
    validate_spec(case.oracle)
    target = _open(case)
    rc = 0
    if case.control:
        v = positive_control(target, case.control)
        mark = "OK" if v.win else "FAIL"
        _p(f"[control] {mark} {v}  (payload={case.control.get('payload')!r})")
        if not v.win:
            _p("  → positive control 실패. 이 상태로 탐색하면 결과를 신뢰할 수 없다"
               "(패치/오염/어댑터 오류 의심).")
            return 3

    b = benchmark(target, b"", n=args.bench)
    _p(f"[bench] {b['n']}회 {b['seconds']:.2f}s = {b['runs_per_s']:.1f} runs/s "
       f"({b['ms_per_run']:.1f} ms/run)")

    # 브루트 착수 전 필수 판정: 표적이 시도를 재사용하는가(실측 19배 차이)
    ru = detect_reuse(target)
    if ru["ok"]:
        _p(f"[reuse] 가능 — 시도당 {ru['ms_per_try']:.3f}ms "
           f"({ru['reason']}) = 1회용 대비 {b['ms_per_run'] / ru['ms_per_try']:.1f}배 빠름")
        rate = 1000.0 / ru["ms_per_try"]
    else:
        _p(f"[reuse] 불가 — {ru['reason']}")
        rate = b["runs_per_s"]

    spec = case.search or {}
    if (spec.get("kind") or "").lower() == "brute":
        space = None
        _, space = generators(spec)
        if space:
            f = feasible(space, rate, float(case.budget.get("minutes", 60)))
            verdict = "가능" if f["ok"] else "불가"
            _p(f"[feasible] space={space:,} @ {rate:.0f}/s = {f['need_human']} "
               f"(budget {case.budget.get('minutes', 60)}m) → {verdict}")
            if not f["ok"]:
                _p("  → 착수 전에 탐색 공간을 줄이거나(알파벳/길이) 오라클을 바꿔라.")
    return rc


def cmd_run(args):
    case = load_case(args.case)
    target = _open(case)
    if args.hex:
        payload = bytes.fromhex(args.hex)
    elif args.payload_file:
        with open(args.payload_file, "rb") as f:
            payload = f.read()
    else:
        payload = args.payload.encode()
    res = target.run(payload, args.timeout)
    _p(f"[result] {res.summary(400)}")
    v = judge(res, case.oracle)
    _p(f"[oracle] {v}")
    if args.save:
        with open(args.save, "wb") as f:
            f.write(payload)
        _p(f"[save] {args.save}")
    return 0 if v.win else 1


def cmd_bench(args):
    case = load_case(args.case)
    target = _open(case)
    b = benchmark(target, b"", n=args.n)
    _p(f"[bench] {b['n']}회 {b['seconds']:.2f}s = {b['runs_per_s']:.1f} runs/s "
       f"({b['ms_per_run']:.2f} ms/run)")
    return 0


def _ledger_path(case):
    return case.raw.get("ledger") or os.path.join(case.root, ".ledger.sqlite")


def _ledger_key(case):
    """Scope history to configuration AND the content of local execution artifacts.

    Additional libc/ld/scripts can be declared with top-level artifacts: [paths].
    Remote state changes can be named with adapter.session_id.
    """
    files = {}
    cwd = Path(case.adapter.get('cwd') or case.root)
    def record(value):
        if not isinstance(value, str):
            return
        path = Path(value).expanduser()
        if not path.is_absolute():
            path = cwd / path
        if path.is_file():
            with path.open('rb') as stream:
                files[str(path.resolve())] = hashlib.file_digest(stream, 'sha256').hexdigest()
    def walk(node):
        if isinstance(node, dict):
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)
        elif isinstance(node, str):
            record(node)
    walk(case.adapter)
    for artifact in case.raw.get('artifacts', []):
        path = Path(artifact).expanduser()
        path = path if path.is_absolute() else Path(case.root) / path
        if not path.is_file():
            raise ValueError(f'identity artifact missing: {path}')
        record(str(path))
    # Include conventional bundled runtime libraries alongside the target.
    target = case.adapter.get('path')
    if target and Path(target).is_file():
        for pattern in ('libc.so*', 'ld*.so*'):
            for path in Path(target).parent.glob(pattern):
                record(str(path))
    document = {'adapter': case.adapter, 'oracle': case.oracle,
                'control': case.control, 'files': files}
    digest = hashlib.sha256(json.dumps(document, sort_keys=True, default=str).encode()).hexdigest()
    return f'{case.name}@{digest}'


def cmd_solve(args):
    case = load_case(args.case)
    if not case.control:
        _p('[control] FAIL: control 미정의 → 탐색 중단')
        return 3
    validate_spec(case.oracle)
    validate_spec(case.control.get('expect') or case.control.get('oracle') or
                  {'type': 'exit_code', 'value': 0})
    chal = _ledger_key(case)
    target = _open(case)
    v = positive_control(target, case.control)
    if not v.win:
        _p(f'[control] FAIL {v} → 중단. (probe 로 먼저 진단)')
        return 3
    _p(f'[control] OK {v}')
    ledger = Ledger(_ledger_path(case))
    owner = uuid.uuid4().hex
    try:
        return _solve(args, case, target, ledger, chal, owner)
    finally:
        try:
            ledger.release(owner)
        finally:
            ledger.close()


def _solve(args, case, target, ledger, chal, owner):
    b = benchmark(target, b"", n=args.bench)
    spec = case.search or {}
    kind = (spec.get("kind") or "single").lower()
    _p(f"[search] kind={kind} rate={b['runs_per_s']:.1f}/s jobs={args.jobs}")

    budget_s = float(case.budget.get("minutes", 60)) * 60
    t0 = time.time()
    tried = 0
    found = None

    # A lease outlives the worst-case serial batch; crashed workers become
    # reclaimable after that bound. Normal errors release reservations immediately.
    lease_seconds = max(120, BATCH * (args.timeout or getattr(target, 'timeout', 2)) + 60)

    def reserve(payload, retry_completed=False, span=BATCH):
        if args.no_ledger:
            return True
        prev = ledger.seen(chal, payload)
        retry = retry_completed or args.force or args.retest or bool(prev and prev[0] in ('win', 'unknown'))
        if prev and prev[0] == 'win':
            _p(f'[ledger] 이미 win: {payload!r} — 현재 실행으로 재검증')
        return ledger.claim(chal, payload, owner=owner,
                            lease_seconds=max(lease_seconds, span * (args.timeout or getattr(target, 'timeout', 2)) + 60), retry=retry)

    def consider(payload, res):
        nonlocal tried, found
        tried += 1
        v = judge(res, case.oracle)
        if not args.no_ledger:
            if not ledger.finish(chal, payload, owner=owner, adapter=res.adapter,
                                 status=v.status, detail=v.detail, rc=res.rc,
                                 signal=res.signal, ms=res.ms):
                _p('[ledger] 선점 소유권 변경 — 이 결과로 성공을 선언하지 않음')
                return v
        if v.win:
            found = (payload, res, v)
        return v

    if kind == "greedy":
        # 접두 확장: 각 위치에서 metric 최대 문자를 고른다(그라디언트 없으면 중단).
        alphabet = spec.get("alphabet", "hex")
        max_len = int(spec.get("max_len", 32))
        prefix = (spec.get("prefix") or "").encode()
        mspec = spec.get("metric") or dict(case.oracle, metric_regex=spec.get("metric_regex"))
        for pos in range(max_len):
            cands = greedy_candidates(prefix, alphabet)
            if not all(reserve(p, retry_completed=True, span=len(cands)) for p in cands):
                _p('[INCOMPLETE] greedy 후보 일부를 다른 실행이 선점 — 불완전한 비교로 다음 접두어를 선택하지 않음')
                return 1
            results = run_many(target, cands, jobs=args.jobs, timeout=args.timeout)
            scored = []
            for cand, res in zip(cands, results):
                consider(cand, res)
                if found:
                    break
                scored.append((metric(res, mspec), cand))
            if found:
                break
            if not scored:
                break
            scored.sort(key=lambda x: -x[0])
            best_metric, best = scored[0]
            if best_metric <= pos:
                _p(f"[greedy] pos={pos} 최대 metric={best_metric} (기대 {pos + 1}) → 그라디언트 없음, 중단")
                break
            prefix = best
            _p(f"[greedy] pos={pos} → {prefix!r} (metric={best_metric})")
            if time.time() - t0 > budget_s:
                _p("[budget] 시간 초과")
                break
    else:
        it, space = generators(spec)
        reuse = None
        if getattr(args, "reuse", "auto") != "off":
            ru = detect_reuse(target)
            if ru["ok"]:
                reuse = ru
                _p(f"[reuse] 가능 — 시도당 {ru['ms_per_try']:.3f}ms "
                   f"(1회용 {b['ms_per_run']:.1f}ms 대비 {b['ms_per_run'] / ru['ms_per_try']:.1f}배)")
            elif getattr(args, "reuse", "auto") == "on":
                _p(f"[reuse] 강제 지정 실패: {ru['reason']} → 일반 모드로 진행")
        if space:
            rate = (1000.0 / reuse["ms_per_try"]) if reuse else b["runs_per_s"]
            f = feasible(space, rate, float(case.budget.get("minutes", 60)))
            _p(f"[feasible] space={space:,} @ {rate:.0f}/s → {f['need_human']} "
               f"({'가능' if f['ok'] else '불가'})")

        def payload_iter():
            for p in it:
                if reserve(p):
                    yield p

        if reuse:
            stream = scan_reuse(target, payload_iter(), timeout=args.timeout or 2.0)
            for p_, r_ in stream:
                consider(p_, r_)
                if tried and tried % 2048 == 0:
                    _p(f"[progress] tried={tried} "
                       f"{tried / max(1e-9, time.time() - t0):.0f}/s last={p_[:32]!r}"
                       f"{'…' if len(p_) > 32 else ''}")
                if found or time.time() - t0 > budget_s or (args.max and tried >= args.max):
                    break
        else:
            batch = []
            for payload in payload_iter():
                if time.time() - t0 > budget_s or (args.max and tried >= args.max):
                    break
                batch.append(payload)
                batch_limit = min(BATCH, args.max - tried) if args.max else BATCH
                if len(batch) >= batch_limit:
                    for p_, r_ in zip(batch, run_many(target, batch, jobs=args.jobs, timeout=args.timeout)):
                        consider(p_, r_)
                    batch = []
                    if tried and tried % (BATCH * 4) < BATCH:
                        rate = tried / max(1e-9, time.time() - t0)
                        _p(f"[progress] tried={tried} {rate:.1f}/s last={payload[:32]!r}"
                            f"{'…' if len(payload) > 32 else ''}")
                    if found or time.time() - t0 > budget_s or (args.max and tried >= args.max):
                        break
            if batch and not found and time.time() - t0 <= budget_s:
                for p_, r_ in zip(batch, run_many(target, batch, jobs=args.jobs, timeout=args.timeout)):
                    consider(p_, r_)
    dt = time.time() - t0
    _p(f"[done] tried={tried} in {dt:.1f}s ({tried / dt if dt else 0:.1f}/s)")
    if found:
        payload, res, v = found
        out = os.path.join(case.root, "found.bin")
        with open(out, "wb") as f:
            f.write(payload)
        _p(f"[WIN] {v} payload={payload!r}")
        _p(f"      hex={payload.hex()}  saved={out}")
        return 0
    _p("[MISS] 조건 만족 payload 없음 — 오라클/알파벳/길이 가정을 재검토")
    return 1


def cmd_trace(args):
    """payload 1회를 gdb 아래에서 돌리고 상태를 한 번에 요약한다."""
    from .trace import RoutingError as _RE
    case = load_case(args.case)
    if args.hex:
        payload = bytes.fromhex(args.hex)
    elif args.payload_file:
        payload = open(args.payload_file, "rb").read()
    else:
        payload = (args.payload or "").encode()
    try:
        res = trace(case, payload, breaks=args.brk, extra=args.extra)
    except _RE as e:
        _p(f"[trace] 불가: {e}")
        return 2
    s = summarize(res)
    lines = [ln for ln in res["output"].splitlines() if ln.strip()]
    if not args.raw:
        lines = lines[-args.lines:] if args.lines else lines
    for ln in lines:
        _p(ln)
    _p("")
    _p(f"[trace] signal={s['signal']} frame0={s['frame0'][:90] or '-'} "
       f"heap_chunks={s['heap_chunks']} {s['ms']:.0f}ms")
    if s["regs"]:
        _p("[regs] " + " ".join(f"{k}={v}" for k, v in s["regs"].items()))
    if s["empty"]:
        _p("[trace] gdb 출력 없음 — 표적이 즉시 종료했거나 gdb 부재")
        return 1
    return 0


def cmd_libcid(args):
    from . import libcid as L

    if args.install:
        path = L.install(args.install, args.dir or ".", args.sha256, args.db)
        prof = L.libc_profile(path)
        _p(f"[install] {path} (sha256={L.sha256(path)[:16]}…)")
        _p("  " + "  ".join(f"{k}={v:#x}" for k, v in prof.items() if k in
                            ("system", "puts", "str_bin_sh", "__libc_start_main_ret")))
        _p("[next] pwntools: libc = ELF('./libc.so.6'); base = leak_puts - libc.sym['puts']")
        return 0

    leaks = L.parse_leaks(args.symbol)
    if not leaks:
        _p("[error] --symbol NAME=0xADDR 또는 --install URL 이 필요하다")
        return 2
    _p("[leaks] " + "  ".join(f"{k}={v:#x}" for k, v in leaks.items()))

    if args.libc:
        prof = L.libc_profile(args.libc)
        ev = L.evaluate(leaks, prof)
        _p(f"[local] {args.libc}")
        _p("  " + "  ".join(f"{k}={v:#x}" for k, v in prof.items()))
        if ev["ok"]:
            _p(f"[base] {ev['base']:#x}  (page-aligned ✓, {len(ev['known'])}개 심볼 일치)")
            for k, b in ev["bases"].items():
                _p(f"    {k:<26} {leaks[k]:#016x} - {prof[k]:#x} = {b:#x}")
            _p("[next] 이 libc가 맞다. 오프셋은 위 표에서 바로 사용.")
            return 0
        _p(f"[MISMATCH] bases={[hex(b) for b in ev['distinct_bases']]} "
           f"aligned={ev['aligned']} → 이 libc이 아니다(또는 leak 심볼명이 틀렸다)")
        return 1

    cands = []
    if not args.offline:
        try:
            cands = L.query_libc_rip(leaks, timeout=args.timeout)
            _p(f"[online] libc.rip 후보 {len(cands)}개")
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            _p(f"[online] 실패({e}) → 오프라인 DB로 전환")

    good = L.filter_candidates(leaks, cands)
    if not good and not cands:
        entries = L.db_load(args.db)
        for e in entries:
            if L.evaluate(leaks, e.get("symbols") or {})["ok"]:
                good.append({"id": e["id"], "base": L.evaluate(leaks, e["symbols"])["base"],
                             "profile": e["symbols"], "download_url": e.get("path"),
                             "sha256": e.get("sha256"), "matched": len(leaks)})
        _p(f"[offline] DB {len(entries)}개 → 일치 {len(good)}개")

    if not good:
        _p("[MISS] 정합 후보 없음. 심볼명 확인(puts/printf/system/__libc_start_main_ret) "
           "또는 두 번째 leak 필요.")
        return 1

    _p(f"[result] 정합 후보 {len(good)}개")
    _p(f"  {'id':<44} {'base':<14} {'system':<10} {'binsh':<10} matched")
    for c in good[:args.limit]:
        prof = c["profile"]
        _p(f"  {(c['id'] or '?')[:44]:<44} {c['base']:#014x} "
           f"{L.fmt_off(prof.get('system')):<10} {L.fmt_off(prof.get('str_bin_sh')):<10} {c['matched']}")
    if len(good) > args.limit:
        _p(f"  … {len(good) - args.limit}개 생략 (--limit)")

    bases = sorted({c["base"] for c in good})
    if len(bases) == 1:
        base = bases[0]
        _p(f"[base] {base:#x}  (page-aligned ✓, 심볼 {len(leaks)}개)")
        if len(good) > 1:
            keys = set().union(*[set(c["profile"]) for c in good])
            diff = sorted(k for k in keys
                          if len({c["profile"].get(k) for c in good}) > 1)
            _p(f"[warn] 빌드 {len(good)}개가 같은 base — 오프셋 차이: {', '.join(diff) or '없음'}")
            _p("       system/puts가 같으면 그대로 진행. str_bin_sh가 다르면 /bin/sh은 leak으로 재확인.")
        c = good[0]
        url = c.get("download_url") or ""
        if url.startswith("http"):
            _p(f"[next] libc 받기: python3 -m pwnkit libcid --install {url} "
               f"--dir ./ --sha256 {c.get('sha256') or ''}")
        else:
            _p(f"[next] 로컬 libc: {url}")
        if args.save and url.startswith("http"):
            path = L.install(url, args.save, c.get("sha256"), args.db)
            _p(f"[save] {path}")
        return 0

    _p(f"[MISS] base 미확정 — 후보 base가 {len(bases)}종류다. 심볼을 하나 더 넣어라 "
       f"(printf / __libc_start_main_ret).")
    return 1


def cmd_stats(args):
    case = load_case(args.case)
    ledger = Ledger(_ledger_path(case))
    chal = _ledger_key(case)
    s = ledger.stats(chal)
    _p(f"[stats] {case.name} total={s['total']}")
    for status, n in sorted(s["by_status"].items()):
        _p(f"  {status:8s} {n:6d}  avg={s['avg_ms'].get(status, 0):.2f}ms")
    if s["signals"]:
        _p(f"  signals  {s['signals']}")
    for payload, detail, ts in ledger.wins(chal):
        _p(f"  WIN {payload[:60]!r} {detail}")
    ledger.close()
    return 0


def main(argv=None):
    disable_core_dumps()  # 크래시 반복 시 코어 덤프로 느려지는 것 방지
    ap = argparse.ArgumentParser(prog="pwnkit", description="3계층 pwn 하네스")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p):
        p.add_argument("case", help="case.yaml 경로")
        p.add_argument("--timeout", type=float, default=None)

    p = sub.add_parser("probe", help="어댑터 확인 + positive control + 처리율/feasibility")
    common(p)
    p.add_argument("--bench", type=int, default=30)
    p.set_defaults(func=cmd_probe)

    p = sub.add_parser("run", help="payload 1회 실행 + 판정")
    common(p)
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--payload")
    g.add_argument("--hex")
    g.add_argument("--payload-file")
    p.add_argument("--save")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("bench", help="처리율만 측정")
    common(p)
    p.add_argument("-n", type=int, default=100)
    p.set_defaults(func=cmd_bench)

    p = sub.add_parser("solve", help="탐색 실행")
    common(p)
    p.add_argument("--jobs", type=int, default=4)
    p.add_argument("--bench", type=int, default=20)
    p.add_argument("--max", type=int, default=0, help="최대 시도 수")
    p.add_argument("--no-ledger", action="store_true")
    p.add_argument("--force", action="store_true", help="원장 무시하고 재시도")
    p.add_argument("--retest", action="store_true", help="lose 도 재시도")
    p.add_argument("--reuse", choices=["auto", "on", "off"], default="auto",
                   help="한 연결로 시도 재사용(실측 19배). auto=자동 판정")
    p.set_defaults(func=cmd_solve)

    p = sub.add_parser("stats", help="원장 통계")
    common(p)
    p.set_defaults(func=cmd_stats)

    p = sub.add_parser("trace", help="payload 1회를 gdb로 추적(레지스터·스택·힙·매핑)")
    p.add_argument("case", help="case.yaml 경로")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--payload")
    g.add_argument("--hex")
    g.add_argument("--payload-file")
    p.add_argument("--brk", action="append", metavar="LOC", help="breakpoint (예: '*main+0x120')")
    p.add_argument("--extra", action="append", metavar="GDB", help="추가 gdb 명령 (예: heap, bins)")
    p.add_argument("--lines", type=int, default=60, help="출력 마지막 N줄 (0=전부)")
    p.add_argument("--raw", action="store_true", help="gdb 원본 전부")
    p.set_defaults(func=cmd_trace)

    p = sub.add_parser("libcid", help="libc 식별: leak → base/오프셋 (로컬 libc·libc.rip·오프라인 DB)")
    p.add_argument("--symbol", action="append", metavar="NAME=0xADDR",
                   help="누수 심볼 (여러 번 사용 가능)")
    p.add_argument("--libc", help="문제가 배포한 libc.so.6 경로")
    p.add_argument("--offline", dest="offline", action="store_true", help="네트워크 조회 생략")
    p.add_argument("--db", default=os.path.expanduser("~/.cache/pwnkit/libc"))
    p.add_argument("--limit", type=int, default=10)
    p.add_argument("--timeout", type=float, default=15.0)
    p.add_argument("--install", metavar="URL", help="libc 다운로드 후 오프셋 출력")
    p.add_argument("--dir", help="--install 저장 위치")
    p.add_argument("--sha256", help="--install 시 무결성 검증")
    p.add_argument("--save", metavar="DIR", help="후보가 1개일 때 자동 다운로드")
    p.set_defaults(func=cmd_libcid)

    args = ap.parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())