/* 1회용 표적: 시도마다 새 프로세스가 필요하다(재사용 불가 대조군) */
#include <stdio.h>
#include <string.h>
int main(void) {
    char buf[64];
    if (!fgets(buf, sizeof buf, stdin)) return 1;
    buf[strcspn(buf, "\n")] = 0;
    puts(strcmp(buf, "c0") == 0 ? "WIN" : "NO");
    return 0;
}