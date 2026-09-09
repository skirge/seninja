#include <stdio.h>
#include <stdlib.h>

void vuln_oob_read(int idx) {
    unsigned int table[8] = {11,22,33,44,55,66,77,88};
    unsigned int v = table[idx];
    printf("value=%u\n", v);
}

int main(int argc, char **argv) {
    if (argc < 2) return 1;
    vuln_oob_read(atoi(argv[1]));
    return 0;
}
