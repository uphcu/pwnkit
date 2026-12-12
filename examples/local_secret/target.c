/* pwnkit 검증용 미니 표적 — 실제 취약점은 없고 하네스 경로만 검증한다.
 *  - argv[1] 또는 stdin 한 줄을 받아 비밀 접두와 비교
 *  - 항상 score=<맞은 접두 길이> 출력(그리디 metric 검증)
 *  - "CRASH" 로 시작하면 널 역참조(크래시 판정 검증)
 *  - 정답이면 "WIN flag{local_secret_ok}"
 */
#include <stdio.h>
#include <string.h>

static const char SECRET[] = "k9x";
static const char FLAG[] = "flag{local_secret_ok}";

int main(int argc, char **argv) {
    char buf[256] = {0};
    if (argc > 1) {
        strncpy(buf, argv[1], sizeof(buf) - 1);
    } else {
        if (!fgets(buf, sizeof(buf), stdin)) return 2;
        buf[strcspn(buf, "\n")] = 0;
    }
    if (strncmp(buf, "CRASH", 5) == 0) {
        volatile char *p = (char *)0;
        *p = 'x';                     /* SIGSEGV */
    }
    int n = 0;
    while (n < 3 && buf[n] == SECRET[n]) n++;
    printf("score=%d\n", n);
    if (n == 3) {
        printf("WIN %s\n", FLAG);
        return 0;
    }
    printf("lose\n");
    return 1;
}