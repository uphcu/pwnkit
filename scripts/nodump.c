/* nodump — 자식을 non-dumpable 로 만들어 코어 덤프 파이프(apport)를 건너뛴다.
 *
 * Ubuntu 기본 core_pattern 은 `|/usr/share/apport/apport ...` 라서
 * `ulimit -c 0` 으로도 SIGSEGV 한 번에 ~130ms 가 사라진다.
 * PR_SET_DUMPABLE=0 은 커널이 코어를 아예 만들지 않게 하므로 1ms 대로 돌아온다.
 *
 * build:  cc -O2 -o bin/nodump scripts/nodump.c
 * usage:  nodump <절대경로 실행파일> [args...]
 */
#include <stdio.h>
#include <sys/prctl.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: nodump <path> [args...]\n");
        return 2;
    }
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    execv(argv[1], argv + 1);
    perror("execv");
    return 127;
}