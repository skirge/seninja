#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void vuln_int_overflow(unsigned int n, const char *input) {
    unsigned int sz = n * 8;
    char *p = (char *)malloc(sz);
    if (!p) return;
    strcpy(p, input);
    printf("allocated=%u first=%c\n", sz, p[0]);
    free(p);
}

int main(int argc, char **argv) {
    if (argc < 3) return 1;
    unsigned int n = (unsigned int)strtoul(argv[1], NULL, 10);
    vuln_int_overflow(n, argv[2]);
    return 0;
}
