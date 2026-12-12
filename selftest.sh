#!/usr/bin/env bash
# pwnkit 자체 검증 — "실제로 돌아간 출력"만 PASS 로 센다.
#   bash selftest.sh
set -u
cd "$(dirname "$0")"
PASS=0; FAIL=0
ok()  { echo "  PASS  $1"; PASS=$((PASS+1)); }
no()  { echo "  FAIL  $1"; FAIL=$((FAIL+1)); }
has() { grep -qF -- "$1" <<<"$2"; }
run() { python3 -m pwnkit "$@" 2>&1; }
SRV_PID=""

cleanup() { [[ -n "$SRV_PID" ]] && kill "$SRV_PID" 2>/dev/null; }
trap cleanup EXIT

echo "== 0. 표적 빌드"
if gcc -O0 -o examples/local_secret/target examples/local_secret/target.c \
   && gcc -O0 -o examples/reuse_oracle/target examples/reuse_oracle/target.c \
   && gcc -O0 -o examples/oneshot_oracle/target examples/oneshot_oracle/target.c; then
  ok "gcc build"
else
  no "gcc build"; exit 1
fi

echo "== 1. positive control 이 깨진 하네스를 거부하는가"
cat > /tmp/pk_bad_control.yaml <<'YAML'
name: bad_control
adapter: {kind: auto, path: PLACEHOLDER, delivery: argv}
control: {payload: "zzz", expect: {type: marker, value: "NOPE_NEVER"}}
oracle: {type: marker, value: "WIN "}
search: {kind: single, payload: "x"}
YAML
sed -i "s|PLACEHOLDER|$PWD/examples/local_secret/target|" /tmp/pk_bad_control.yaml
OUT=$(run probe /tmp/pk_bad_control.yaml --bench 3); RC=$?
{ [[ $RC -eq 3 ]] && has "control] FAIL" "$OUT"; } && ok "control FAIL → exit 3" || no "control FAIL (rc=$RC)"

echo "== 2. 로컬 어댑터 probe (control + 처리율 + feasibility)"
OUT=$(run probe examples/local_secret/case.yaml --bench 20); RC=$?
{ [[ $RC -eq 0 ]] && has "control] OK" "$OUT" && has "runs/s" "$OUT" && has "space=84" "$OUT"; } \
  && ok "probe: control OK / bench / space=84" || no "probe ($RC): $OUT"

echo "== 3. 단발 실행 판정"
OUT=$(run run examples/local_secret/case.yaml --payload k9x); RC=$?
{ [[ $RC -eq 0 ]] && has "WIN " "$OUT"; } && ok "run WIN → exit 0" || no "run WIN (rc=$RC)"
OUT=$(run run examples/local_secret/case.yaml --payload k9y); RC=$?
{ [[ $RC -eq 1 ]] && has "oracle] lose" "$OUT"; } && ok "run lose → exit 1" || no "run lose (rc=$RC)"

echo "== 4. 크래시 / 타임아웃 분류"
OUT=$(run run examples/crash_check/case.yaml --payload CRASH); RC=$?
{ [[ $RC -eq 0 ]] && has "signal=11" "$OUT" && has "win(SIGSEGV)" "$OUT"; } && ok "crash → win(SIGSEGV)" || no "crash ($RC): $OUT"
OUT=$(run run examples/timeout_check/case.yaml --payload x); RC=$?
{ [[ $RC -eq 1 ]] && has "unknown(timeout)" "$OUT"; } && ok "timeout → unknown(≠lose)" || no "timeout ($RC): $OUT"

echo "== 5. brute 탐색"
OUT=$(run solve examples/local_secret/case.yaml --jobs 4 --no-ledger); RC=$?
{ [[ $RC -eq 0 ]] && has "WIN" "$OUT" && has "payload=b'k9x'" "$OUT"; } && ok "brute → k9x" || no "brute ($RC): $OUT"

echo "== 6. greedy 탐색 (metric 기반, 시도 수 < 전수)"
OUT=$(run solve examples/local_greedy/case.yaml --jobs 5 --no-ledger); RC=$?
TRIED=$(grep -oE 'tried=[0-9]+' <<<"$OUT" | head -1 | cut -d= -f2)
{ [[ $RC -eq 0 ]] && has "payload=b'k9x'" "$OUT" && [[ ${TRIED:-999} -lt 84 ]]; } \
  && ok "greedy → k9x in ${TRIED:-?} tries (<84)" || no "greedy ($RC, tried=${TRIED:-?}): $OUT"

echo "== 7. 원격 어댑터 (TCP)"
python3 tests/remote_server.py 9999 >/tmp/pk_srv.log 2>&1 & SRV_PID=$!
for _ in $(seq 1 30); do grep -q listening /tmp/pk_srv.log && break; sleep 0.1; done
OUT=$(run probe examples/remote_secret/case.yaml --bench 10); RC=$?
{ [[ $RC -eq 0 ]] && has "adapter] remote" "$OUT" && has "control] OK" "$OUT"; } && ok "remote probe" || no "remote probe ($RC): $OUT"
OUT=$(run solve examples/remote_secret/case.yaml --jobs 4); RC=$?
{ [[ $RC -eq 0 ]] && has "payload=b'k9x'" "$OUT"; } && ok "remote solve → k9x" || no "remote solve ($RC): $OUT"
kill "$SRV_PID" 2>/dev/null; SRV_PID=""

echo "== 8. arch routing (optional external x86-64 QEMU target)"
if [[ -n "${PWNKIT_QEMU_CASE:-}" && -f "${PWNKIT_QEMU_CASE}" ]]; then
  OUT=$(run probe "$PWNKIT_QEMU_CASE" --bench 3); RC=$?
  { [[ $RC -eq 0 ]] && has "adapter] qemu-x86_64" "$OUT" && has "control] OK" "$OUT"; } \
    && ok "qemu routing + control" || no "qemu routing ($RC): $OUT"
else
  echo "  SKIP  no external QEMU case configured (set PWNKIT_QEMU_CASE to test)"
fi

echo "== 9. 원장(중복 차단)"
rm -f examples/local_secret/.ledger.sqlite
OUT=$(run solve examples/local_secret/case.yaml --jobs 4); RC=$?
OUT2=$(run solve examples/local_secret/case.yaml --jobs 4); RC2=$?
OUT3=$(run stats examples/local_secret/case.yaml)
{ [[ $RC -eq 0 ]] && has "ledger] 이미 win" "$OUT2" && has "total=" "$OUT3"; } \
  && ok "ledger: win 기록 + 재실행 skip + stats" || no "ledger ($RC/$RC2): $OUT2"

echo "== 10. libcid: 로컬 libc 정합성 / 불일치 거부 =="
LIBC=/usr/lib/x86_64-linux-gnu/libc.so.6
if [[ -f $LIBC ]]; then
  read -r LPUT LSYM <<<"$(python3 - <<'PY'
from pwnkit import libcid as L
p = '/usr/lib/x86_64-linux-gnu/libc.so.6'
prof = L.libc_profile(p); base = 0x7f1234500000
print(f"{base+prof['puts']:#x} {base+prof['system']:#x}")
PY
)"
  OUT=$(run libcid --libc $LIBC --symbol puts=$LPUT --symbol system=$LSYM); RC=$?
  { [[ $RC -eq 0 ]] && has "[base] 0x7f1234500000" "$OUT"; } \
    && ok "libcid local → base 확정" || no "libcid local ($RC): $OUT"
  OUT=$(run libcid --libc $LIBC --symbol puts=$LPUT --symbol system=$((LSYM + 0x1000))); RC=$?
  { [[ $RC -eq 1 ]] && has "MISMATCH" "$OUT"; } \
    && ok "libcid mismatch 거부" || no "libcid mismatch ($RC)"

  echo "== 11. libcid: 오프라인 DB 매칭 =="
  rm -rf /tmp/pkdb_test
  python3 -c "from pwnkit import libcid as L; L.db_add('$LIBC','test-libc',db='/tmp/pkdb_test')" >/dev/null
  OUT=$(run libcid --offline --db /tmp/pkdb_test --symbol puts=$LPUT --symbol system=$LSYM); RC=$?
  { [[ $RC -eq 0 ]] && has "[base] 0x7f1234500000" "$OUT"; } \
    && ok "libcid offline DB 매칭" || no "libcid offline ($RC): $OUT"
  OUT=$(run libcid --offline --db /tmp/pkdb_test --symbol puts=$LPUT --symbol system=$((LSYM + 0x1000))); RC=$?
  [[ $RC -eq 1 ]] && ok "libcid offline 미스 → exit 1" || no "libcid offline miss (rc=$RC)"

  echo "== 12. libcid: 온라인 조회(네트워크/DB 미등록 시 SKIP) =="
  OUT=$(run libcid --symbol puts=$LPUT --symbol system=$LSYM --timeout 8); RC=$?
  if has "[online] 실패" "$OUT" || has "후보 0개" "$OUT"; then
    echo "  SKIP  libc.rip 미등록 또는 네트워크 차단"
  else
    { [[ $RC -eq 0 ]] && has "[base] 0x7f1234500000" "$OUT"; } \
      && ok "libcid online → base 확정" || no "libcid online ($RC): $(head -3 <<<"$OUT")"
  fi
else
  echo "  SKIP  x86_64 libc 없음"
fi

echo "== 13. 재사용 판정 (브루트 착수 전 필수 — 실측 19배 차이)"
OUT=$(run probe examples/reuse_oracle/case.yaml --bench 20); RC=$?
{ [[ $RC -eq 0 ]] && has "[reuse] 가능" "$OUT"; } \
  && ok "재사용 표적 → 가능 판정" || no "reuse detect ($RC): $OUT"
OUT=$(run probe examples/oneshot_oracle/case.yaml --bench 20); RC=$?
{ [[ $RC -eq 0 ]] && has "[reuse] 불가" "$OUT"; } \
  && ok "1회용 표적 → 불가 판정" || no "oneshot detect ($RC): $OUT"

echo "== 14. 재사용 모드가 실제로 더 빠른가 (같은 탐색 공간)"
OUT=$(run solve examples/reuse_oracle/case.yaml --no-ledger); RC=$?
RA=$(sed -n 's/.*(\([0-9.]*\)\/s).*/\1/p' <<<"$OUT" | tail -1)
{ [[ $RC -eq 0 ]] && has "payload=b'c0'" "$OUT" && has "[reuse] 가능" "$OUT"; } \
  && ok "reuse solve → c0 (${RA:-?}/s)" || no "reuse solve ($RC): $OUT"
OUT=$(run solve examples/oneshot_oracle/case.yaml --no-ledger --reuse off); RC=$?
RB=$(sed -n 's/.*(\([0-9.]*\)\/s).*/\1/p' <<<"$OUT" | tail -1)
{ [[ $RC -eq 0 ]] && has "payload=b'c0'" "$OUT"; } \
  && ok "oneshot solve → c0 (${RB:-?}/s)" || no "oneshot solve ($RC): $OUT"
if [[ -n "${RA:-}" && -n "${RB:-}" ]] && awk -v a="$RA" -v b="$RB" 'BEGIN{exit !(a > b*2)}'; then
  ok "재사용이 2배 이상 빠름 (${RA} vs ${RB}/s)"
else
  no "재사용 이득 없음 (${RA:-?} vs ${RB:-?}/s)"
fi

echo "== 15. gdb 추적 (trace): 크래시 지점 상태를 한 번에"
if gcc -O0 -o /tmp/pk_trace_crash tests/trace_crash.c 2>/dev/null; then
  cat > /tmp/pk_trace.yaml <<YAML
name: trace_crash
adapter: {kind: exec, path: /tmp/pk_trace_crash, delivery: argv}
oracle: {type: crash}
search: {kind: single, payload: S}
YAML
  CROUT=$(run trace /tmp/pk_trace.yaml --payload SEGV --lines 4); RC=$?
  { [[ $RC -eq 0 ]] && has "signal=SIGSEGV" "$CROUT"; } \
    && ok "trace → SIGSEGV 포착" || no "trace 크래시 ($RC): $(head -3 <<<"$CROUT")"
  OUT=$(run trace /tmp/pk_trace.yaml --payload safe --lines 4); RC=$?
  { has "signal=None" "$OUT"; } && ok "trace → 정상 종료 구분" || no "trace 정상 ($RC)"
  case "$(uname -m)" in
    x86_64) { has "rip=" "$CROUT" && ok "trace → x86 레지스터 파싱"; } || no "trace regs" ;;
    *) echo "  SKIP  레지스터 파싱(비-x86 호스트)" ;;
  esac
else
  echo "  SKIP  gcc 실패"
fi

echo
echo "===== RESULT: PASS=$PASS FAIL=$FAIL ====="
[[ $FAIL -eq 0 ]]