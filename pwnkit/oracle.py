#!/usr/bin/env python3
"""L1 판정 계층 — 실행 결과를 win / lose / crash / unknown 으로만 분류한다.

탐색 코드는 이 판정을 몰라도 된다. 문제별 차이는 spec(dict) 하나로 흡수한다.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

CRASH_SIGNALS = {4: "SIGILL", 6: "SIGABRT", 7: "SIGBUS", 8: "SIGFPE", 11: "SIGSEGV"}


@dataclass
class Verdict:
    status: str          # win | lose | crash | unknown
    detail: str = ""

    @property
    def win(self) -> bool:
        return self.status == "win"

    def __str__(self):
        return f"{self.status}({self.detail})" if self.detail else self.status


def _haystack(res, field: str) -> bytes:
    if field == "out":
        return res.out
    if field == "err":
        return res.err
    return res.out + res.err


def validate_spec(spec: dict | None) -> None:
    """Reject vacuous success conditions before running a target."""
    spec = spec or {}
    kind = (spec.get('type') or 'marker').lower()
    if spec.get('field', 'both') not in ('out', 'err', 'both'):
        raise ValueError('oracle.field must be out, err or both')
    if kind in ('marker', 'regex'):
        value = spec.get('value', 'WIN' if kind == 'marker' else '')
        value = value.encode() if isinstance(value, str) else value
        if not isinstance(value, bytes) or not value:
            raise ValueError('oracle value must be nonempty text or bytes')
        if kind == 'regex' and re.search(value, b'') is not None:
            raise ValueError('oracle regex must not match empty output')
        if kind == 'marker' and spec.get('match', 'prefix') not in ('prefix', 'line', 'contains'):
            raise ValueError('marker match must be prefix, line or contains')
    elif kind == 'all_of':
        children = spec.get('specs')
        if not isinstance(children, list) or not children:
            raise ValueError('all_of requires nonempty specs')
        for child in children:
            validate_spec(child)
    elif kind not in ('exit_code', 'crash'):
        raise ValueError(f'unknown oracle type: {kind}')


def judge(res, spec: dict | None) -> Verdict:
    spec = spec or {}
    validate_spec(spec)
    if res.timed_out:
        return Verdict("unknown", "timeout")
    kind = (spec.get("type") or "marker").lower()
    field = spec.get("field", "both")
    hay = _haystack(res, field)

    if kind == "marker":
        value = spec.get("value", "WIN")
        needle = value.encode() if isinstance(value, str) else value
        if spec.get("ignore_case"):
            needle, hay = needle.lower(), hay.lower()
        match = spec.get('match', 'prefix')
        # A terminal echo of "id; echo MARKER" is not a result line.
        lines = hay.splitlines()
        hit = (needle in hay if match == 'contains' else
               any(line == needle if match == 'line' else line.startswith(needle)
                   for line in lines))
        if hit:
            return Verdict("win", f"marker {value!r}")
        if res.signal in CRASH_SIGNALS:
            return Verdict("crash", CRASH_SIGNALS[res.signal])
        return Verdict("lose", f"no {value!r}")

    if kind == "regex":
        m = re.search(spec["value"].encode(), hay, re.S)
        if m:
            return Verdict("win", f"regex {spec['value']!r}")
        return Verdict("crash" if res.signal in CRASH_SIGNALS else "lose", "")

    if kind == "exit_code":
        expected = spec.get("value", 0)
        expected = expected if isinstance(expected, list) else [expected]
        if res.rc in expected:
            return Verdict("win", f"rc={res.rc}")
        return Verdict("crash" if res.signal in CRASH_SIGNALS else "lose", f"rc={res.rc}")

    if kind == "crash":
        signals = spec.get("signals") or list(CRASH_SIGNALS)
        if res.signal in signals:
            return Verdict("win", CRASH_SIGNALS.get(res.signal, str(res.signal)))
        return Verdict("lose", f"rc={res.rc}")

    if kind == "all_of":
        subs = [judge(res, s) for s in spec.get("specs", [])]
        if all(s.win for s in subs):
            return Verdict("win", "all_of")
        bad = next(s for s in subs if not s.win)
        return Verdict(bad.status, f"all_of: {bad}")

    raise ValueError(f"unknown oracle type: {kind}")


def metric(res, spec: dict | None) -> int:
    """그리디/차분용 부분 신호. 출력에서 첫 정수를 뽑는다(없으면 0)."""
    spec = spec or {}
    pattern = spec.get("metric_regex")
    if not pattern:
        return 1 if judge(res, spec).win else 0
    m = re.search(pattern.encode(), _haystack(res, spec.get("field", "both")))
    return int(m.group(1)) if m else 0


def positive_control(target, control: dict) -> Verdict:
    """하네스 신뢰성 게이트. 문제 착수 전에 정상 입력이 기대대로 도는지 확인한다."""
    if not control:
        return Verdict("unknown", "control 미정의 — 생략")
    payload = control.get("payload", "")
    payload = payload.encode() if isinstance(payload, str) else payload
    res = target.run(payload, control.get("timeout"))
    spec = control.get("expect") or control.get("oracle") or {"type": "exit_code", "value": 0}
    v = judge(res, spec)
    if control.get("forbid_crash") and res.signal:
        return Verdict("lose", f"control 이 크래시: signal={res.signal} — 하네스/바이너리 문제")
    return v
