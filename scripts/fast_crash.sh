#!/usr/bin/env bash
# 크래시가 잦은 탐색을 빠르게 만든다.
#
# Ubuntu 기본 core_pattern 은 apport 파이프라서 SIGSEGV 한 번에 ~135ms 가 사라진다.
# (실측: 135ms → 0.6ms, 235배). ulimit -c 0 으로는 안 막힌다 — 파이프 패턴에는 RLIMIT_CORE 가 적용되지 않는다.
#
#   sudo scripts/fast_crash.sh          # kernel.core_pattern=core 로 변경(재부팅 시 원복)
#   sudo scripts/fast_crash.sh revert   # 원래 apport 파이프로 되돌림
set -euo pipefail

ORIG='|/usr/share/apport/apport -p%p -s%s -c%c -d%d -P%P -u%u -g%g -F%F -- %E'
if [[ "${1:-}" == "revert" ]]; then
  sysctl -w "kernel.core_pattern=$ORIG"
  exit 0
fi

echo "before: $(cat /proc/sys/kernel/core_pattern)"
sysctl -w kernel.core_pattern=core >/dev/null
echo "after : $(cat /proc/sys/kernel/core_pattern)  (ulimit -c 0 이면 코어 파일도 안 남는다)"
echo
echo "측정 예:  python3 -m pwnkit bench examples/local_secret/case.yaml -n 20"
echo "크래시 입력: python3 -m pwnkit run examples/crash_check/case.yaml --payload CRASH"