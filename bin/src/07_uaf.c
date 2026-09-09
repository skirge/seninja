#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void vuln_uaf(const char *input) {
    char *p = (char *)malloc(64);
    if (!p) return;
    strcpy(p, input);
    free(p);
    if (p[0] == 'A') {
        puts("uaf read observed");
    }
}

int main(int argc, char **argv) {
    if (argc < 2) return 1;
    vuln_uaf(argv[1]);
    return 0;
}
