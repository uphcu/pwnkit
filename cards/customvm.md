# 카드: 커스텀 VM / 인터프리터 / 커스텀 링커 — 첫 3수

## 0. 서비스 계약부터 확인 (여기서 절반이 갈린다)
- 이런 서비스는 **"소스 보내고 EOF"** 계약이 흔하다. `nc`로 소스만 보내면 프롬프트도 출력도 없어
  **죽은 서비스로 오진**한다.
```python
s.connect((h, p)); s.sendall(src); s.shutdown(socket.SHUT_WR)
# → 이 뒤에야 컴파일/실행 결과가 온다
```
- 하네스에서는 `adapter.shutdown_write: true`가 이 역할을 한다(기본값). `false`면 영원히 기다린다.

## 1. 첫 3수
1. **문법을 에러로 열거**한다. 문서가 없으므로 `let x = <이름>(1)` 식으로 던져 컴파일 에러 메시지에서
   빌트인/키워드를 수집한다(`fn`, `while`, `buf`, `arr`, `len`, `print` …).
2. **경계검사를 먼저 프로브**한다. 음수, `i%n`(음수), `len(b)`, `i>>60`, 재할당, 다중 버퍼 중첩.
   17종이 전부 막히면 BCE 축은 닫고 **할당기/타입 태깅**으로 축을 옮긴다(오늘 Overheat: 전부 차단).
3. **로컬 재현이 없으면 원격이 오라클**이다. 이때 `pwnkit bench`로 원복 지연을 재고
   `feasible()`로 탐색 가능성을 먼저 계산한다(원격 300ms/회 → 65,536 공간은 5.5시간, 불가).

## 2. 바이너리형 커스텀 링커(MÖBIUS 패턴)
- 정적 링크 stripped → `x86_64-linux-gnu-objdump -d -M intel`(aarch64 호스트에서 필수).
- **포맷 파서를 먼저 쓰고, 검증기보다 포맷을 믿는다**: 매직/헤더 크기/레코드 타입/주소 단위(워드 vs 바이트).
- 재배치 → 게이트 머신이면 **정방향 1회 실행으로 목표 상태를 만들고, 역게이트로 초기 상태를 복원**한다.
  오늘: 112노드 × 12게이트 = 1,344 게이트 GF(257), 역원 `x^171 mod 257`, 탐색 9,326 상태.
- 역산 스크립트는 **재현 스크립트로 자산화**한다(`reproduce_*.py`). 다음 문제에서 파서 골격을 재사용.

## 3. 하네스 config
```yaml
# 원격 VM 서비스
adapter: {kind: remote, host: 43.203.136.1, port: 13357, shutdown_write: true, settle: 0.5, timeout: 20}
oracle:  {type: marker, value: "PWNED"}      # 또는 exit_code / regex
search:  {kind: single, payload_file: exp.vm}
```
```bash
python3 -m pwnkit bench cases/overheat/case.yaml -n 5   # 원격 처리율 먼저
python3 -m pwnkit run   cases/overheat/case.yaml --payload-file exp.vm
```
- 컴파일 실패도 응답이므로 **oracle을 "성공 마커"로만** 잡는다. `rc==0` 같은 값은 컴파일 성공에도 붙는다.

## 4. 함정
- 동적 태깅 언어는 정적 타입 혼동이 불가능하다(정수/핸들 혼용 시 런타임 에러). 타입 축은 일찍 버린다.
- `buf(n)` 상한(예: 65536)이 있으면 "큰 버퍼로 OOB" 계획이 성립하지 않는다 — 상한을 먼저 확인.
- 원격은 라운드마다 바이너리가 바뀔 수 있다 → 하드코딩 오프셋 금지, 매 라운드 재측정.