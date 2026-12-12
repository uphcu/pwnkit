/* 재사용 표적: 한 프로세스가 여러 시도를 받는다 → 브루트가 19배 싸진다 */
#include <stdio.h>
#include <string.h>
int main(void) {
    char buf[64];
    setvbuf(stdout, NULL, _IONBF, 0);
    while (fgets(buf, sizeof buf, stdin)) {
        buf[strcspn(buf, "\n")] = 0;
        if (strcmp(buf, "c0") == 0) { puts("WIN"); return 0; }
        puts("NO");
    }
    return 1;
}