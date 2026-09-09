#include <stdio.h>
#include <stdlib.h>

void vuln_double_free(int k) {
    char *p = (char *)malloc(32);
    if (!p) return;
    if (k > 0) {
        free(p);
    }
    free(p);
}

int main(int argc, char **argv) {
    int k = argc > 1 ? atoi(argv[1]) : 0;
    vuln_double_free(k);
    puts("done");
    return 0;
}
