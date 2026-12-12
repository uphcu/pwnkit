# 카드: heap / 스택 (glibc) — 첫 3수

## 0. 30초 트리아지
```bash
file ./chal && checksec --file=./chal   # 또는 readelf -hW -lW | grep GNU_RELRO
./chal </dev/null                        # 입력 형식/프롬프트 확인
strings -a ./chal | grep -iE "glibc|GNU C Library|version"   # 없으면 libc.so.6 동봉 여부
```
- libc 동봉 → `./libc.so.6`에서 `strings | grep "GNU C Library"`로 정확한 버전(2.31/2.35/2.39).
- 동봉 없으면 원격 서버의 `ldd` 결과를 문제 설명에서 찾거나, tcache 동작(2.32+ safe-linking)으로 추정한다.

## 1. 첫 3수
1. **입력 경로 확정**: argv인지 메뉴인지. `read()` 크기 합산으로 총 입력 길이 계산 → 페이로드 상한.
2. **프리미티브 결정**: `malloc/free` 횟수와 크기 → tcache(≤0x408) / unsorted / fastbin 중 어느 축인지.
3. **leak 먼저**: libc/heap 주소 없으면 익스플로잇 없음. `%s` 무한 읽기, UAF의 fd 포인터, stdout 구조체 순으로 시도.

## 2. 오프셋 카드(먼저 채워라)
| 항목 | 어디서 |
|---|---|
| `__free_hook`/`__malloc_hook` | 2.34에서 제거됨 → 대신 `_IO_2_1_stdout_`/`_IO_list_all` |
| `__libc_system` | `readelf -sW libc.so.6 \| grep system` (심볼 있으면) |
| `main_arena` | `nm -D libc.so.6 \| grep main_arena` |
| tcache per-thread struct | 2.30+ `tcache` 심볼, 없으면 heap base + 고정 오프셋 실측 |
| safe-linking | 2.32+ `fd = ptr ^ (chunk>>12)` — 덮을 때 반드시 XOR |

## 3. 하네스 연결
```yaml
adapter: {kind: auto, path: ./chal, delivery: stdin}
oracle:  {type: marker, value: "flag{"}
search:  {kind: single, payload_file: exploit.bin}   # 실제 익스는 스크립트로
```
- 실제 익스플로잇은 `exploit.py`(pwntools)로 두고, pwnkit은 **오라클/원격 검증**에만 쓴다:
  `pwnkit solve`로 브루트할 대상이 아니라, `pwnkit run`으로 "이 페이로드가 마커를 내는가"만 확인.
- 원격이면 `adapter.kind: remote` + `newline`/`shutdown_write`를 서비스 계약에 맞춘다.

## 4. 함정
- **개행 금지 입력**(`gets`/`scanf("%s")`)에 셸코드 개행이 섞이면 조용히 잘린다 → `assert b"\n" not in payload`.
- 원격은 매 접속마다 스택 주소가 바뀐다 → 로컬 성공을 원격 성공으로 보고하지 말 것(leak 필수).
- 코어 덤프가 파이프(apport)면 크래시 1회 135ms → `scripts/fast_crash.sh` (실측 235배).
- qemu 8.2는 Rust/Go 표적에서 죽는다(`MAPERR addr=0x20`) → 안티디버깅으로 오진 금지, qemu9 static 또는 네이티브 x86.