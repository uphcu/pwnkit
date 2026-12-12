# 카드: 하드웨어 / Verilog 넷리스트 (REV) — 첫 3수

## 0. 모델 검증 게이트 (이걸 건너뛰면 모든 실험이 무효)
poke/시뮬 하네스를 만들었으면 **아무것도 건드리기 전에** 알려진 정상 동작을 끝까지 재현하라.
- 부팅 로그 / UART 문자열 / LED 시퀀스가 원본과 같아야 한다.
- `--public-flat-rw`나 `-O0` 빌드가 **조용히 망가지는** 사례가 있다(신호가 안 잡히는데 에러는 없음).
- 재현 실패 모델에서 뽑은 값은 전부 폐기한다. (pwnkit의 `control`이 이 역할)

## 1. 첫 3수
1. **감소율/주기 1회 측정** → 남은 사이클 계산. 오늘 heat_death: 200k cycles에 카운터 −1,
   초기값 `0x00CEF071CF19C3D19AB6` → 총 1e21 규모 = **정직한 시뮬 불가** 판정(30분 내).
2. **빌드는 대회 전에**. verilator `obj_dir` 재사용 링크 25초 vs 전체 빌드 69분(`Syms.cpp`에서 정지).
   `Syms`만 `-O0`로 분리하면 32분. 대회 중 전체 빌드는 손절 사유.
3. **오라클을 먼저 설계**한다: 사이클당 stderr 1바이트 카운터, UART raw transition 로그, LED 토글.
   "출력이 변하면 성공"이 아니라 **몇 번째 이벤트에서 변하는지**가 신호가 되게 만든다.

## 2. 하네스 config
```yaml
adapter:
  kind: sim
  argv: ["obj_dir3/hdchip", "+maxcycles=400000", "+send=200001:63"]
  delivery: file          # payload 파일 경로를 {payload} 로 넘길 때
oracle: {type: regex, value: "K=(\\w+)", field: out}
search: {kind: ints, start: 0, stop: 6935, step: 1, fmt: "0x{i:x}"}   # FF 인덱스 스캔
budget: {minutes: 45}
```
```bash
python3 -m pwnkit probe cases/heat_death/case.yaml   # control + cyc/s + feasibility
```
- `probe`가 찍는 **cyc/s**가 판단 근거다: 917 cyc/s → 6,335 FF 전수 = 4.5시간 → 불가.

## 3. poke 규칙
- `eval()` **이후**(posedge 뒤)에 써야 값이 유지된다.
- 값을 **0으로 강제하면 hex 변환 루프가 멈춘다** → 1로 강제해 자연 감소시키는 편이 안전한 경우가 많다.
- UART는 인라인 FSM 해석 대신 **raw transition 로그 → 오프라인 디코드**(`ctf-toolkit/scripts/decode_uart_tx.py`).

## 4. 오늘 무용했던 분석 (반복 금지)
- DFF `Q→D` 직결 체인 추적: 4,882쌍 중 직접 엣지 1개 → 동기 카운터는 조합논리를 경유한다.
- UART 역방향 BFS: 58,193/58,197 게이트 도달 = 회로가 완전 연결, ROM 분리 불가.
- 200k 주기 토글 신호 52개 = 카운터가 아니라 UART/FSM. poke하면 출력이 죽는다.

## 5. 시간 배분
- 하네스/빌드에 **문제 1개 시간의 30% 이상** 쓰면 손절. 오늘 heat_death는 빌드 4회 반복으로 2.5시간 0점.
- "10분만 더"가 두 번 나오면 그 문제는 접는다.