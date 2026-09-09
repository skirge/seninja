#include <stdio.h>
#include <string.h>

void vuln_format(const char *input) {
    char buf[128];
    strncpy(buf, input, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';
    printf(buf);
    puts("");
}

int main(int argc, char **argv) {
    if (argc < 2) return 1;
    vuln_format(argv[1]);
    return 0;
}
