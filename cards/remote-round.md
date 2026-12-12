# 카드: 원격 라운드형 서비스 (매 라운드 새 바이너리 / 짧은 제한시간)

## 0. 판별
- 접속할 때마다 ELF/해시가 바뀌고 라운드 제한시간이 짧다(예: 30라운드 × 45초).
- gdb 대화형은 **라운드 1~2 분석에만** 쓴다. 그 뒤로는 오라클을 자동화해야 한다.

## 1. 첫 3수
1. **프로토콜 확정**: 소스/페이로드 길이 필드, 종료 조건(EOF), 응답 형식.
   `read()` 크기 합산으로 허용 입력 길이를 먼저 계산한다.
2. **초고속 오라클**: 프로세스 spawn 없이 **unicorn 에뮬레이션 1.7ms/회**.
   pwntools 프로세스 spawn은 20~40ms라 라운드형에 부적합.
3. **판정 기준을 마커로 고정**: "출력이 나왔다 ≠ 통과". 제로 버퍼 write로 144바이트가 나와도 실패다(실측 오탐 52%).
   서버가 주는 성공 토큰/`Correct`/플래그 형식을 마커로 잡는다.

## 2. 스택 주소가 섞인 게이트
- `[ptr]>>3 XOR [rip+X]` 처럼 스택 주소가 해시에 섞이면, 유니콘의 가짜 스택에서 푼 해는 원격에서 재현되지 않는다.
  증상: **로컬 100% 통과 / 라이브 `00`×16**.
- 순서: 리크로 `saved_rbp` 확보 → `SP_HINT`로 에뮬레이터 스택 재배치 → **그 다음** 게이트 솔빙.
  순서를 뒤집으면 푼 해를 전부 버려야 한다.

## 3. 하네스 config
```yaml
adapter: {kind: remote, host: X, port: Y, newline: false, shutdown_write: true, settle: 0.3}
oracle:  {type: marker, value: "CORRECT", field: out}
search:  {kind: single, payload_file: round_payload.bin}
budget:  {minutes: 30}
```
- 라운드마다 payload가 달라지면 `search.kind: callback`으로 `module:function`을 붙여 제너레이터를 갈아끼운다.
- `ledger`가 라운드별 payload/응답을 남기므로, 실패 라운드를 재현할 때 그대로 재전송하면 된다.

## 4. 처리율 계산은 필수
```bash
python3 -m pwnkit bench cases/round/case.yaml -n 10
# 1회 350ms → 8바이트 브루트(2^64) 불가, 2^12(4096) = 24분 → 예산 안
```
- 원격 지연이 지배적이면 **탐색 공간을 줄이는 것만이 답**이다. 병렬 접속은 서버 rate limit에 걸린다
  (오늘 StudioRoom: 초당 다량 요청 시 `요청이 많습니다` → 2.5초 간격).

## 5. 함정
- 서버가 연결을 안 닫으면 `settle`(기본 0.35s)만큼 기다린 뒤 응답 종료로 본다. `settle`이 짧으면 응답 절단.
- `shutdown(SHUT_WR)`을 안 하면 "소스 보내고 EOF" 계약 서비스는 영원히 대기한다.
- 재연결마다 새 프로세스 → ASLR/힙 레이아웃이 바뀐다. 주소를 재사용하지 말고 매 라운드 리크.