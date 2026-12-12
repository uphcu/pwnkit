/* trace 검증용: 인자가 'S'로 시작하면 SIGSEGV */
#include <stdlib.h>
int main(int c, char **v) {
    char *p = malloc(32);
    if (c > 1 && v[1][0] == 'S') { volatile int *q = 0; *q = 1; }
    free(p);
    return 0;
}