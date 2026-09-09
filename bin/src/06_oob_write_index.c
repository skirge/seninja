#include <stdio.h>
#include <stdlib.h>

void vuln_oob_write(int idx, int val) {
    int arr[8] = {0};
    arr[idx] = val;
    printf("done: %d\n", arr[0]);
}

int main(int argc, char **argv) {
    if (argc < 3) return 1;
    vuln_oob_write(atoi(argv[1]), atoi(argv[2]));
    return 0;
}
