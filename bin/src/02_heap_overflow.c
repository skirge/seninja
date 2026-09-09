#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char data[16];
    unsigned int canary;
} chunk_t;

void vuln_heap(const char *input) {
    chunk_t *c = (chunk_t *)malloc(sizeof(chunk_t));
    if (!c) return;
    c->canary = 0xCAFEBABE;
    strcpy(c->data, input);
    if (c->canary != 0xCAFEBABE) {
        puts("heap metadata touched");
    }
    free(c);
}

int main(int argc, char **argv) {
    if (argc < 2) return 1;
    vuln_heap(argv[1]);
    return 0;
}
