#include <stdio.h>
#include <string.h>

void arm_vuln_copy(const char *input) {
    char out[48];
    size_t n = strlen(input);
    if (n > 64) {
        puts("long input path");
    }
    memcpy(out, input, n + 1);
    puts(out);
}

int main(int argc, char **argv) {
    if (argc < 2) return 1;
    arm_vuln_copy(argv[1]);
    return 0;
}
