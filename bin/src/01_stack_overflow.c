#include <stdio.h>
#include <string.h>

static int gate = 0x12345678;

void vuln_copy(const char *input) {
    char buf[32];
    strcpy(buf, input);
    if (gate == 0x41414141) {
        puts("gate opened");
    }
    printf("echo: %s\n", buf);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        puts("usage: ./01_stack_overflow <input>");
        return 1;
    }
    vuln_copy(argv[1]);
    return 0;
}
