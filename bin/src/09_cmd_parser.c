#include <stdio.h>
#include <string.h>

void admin_path(const char *arg) {
    char buf[24];
    strcpy(buf, arg);
    puts("admin path reached");
}

void parse_cmd(const char *cmd, const char *arg) {
    if (!strcmp(cmd, "PING")) {
        puts("pong");
    } else if (!strcmp(cmd, "ADMIN")) {
        admin_path(arg);
    } else {
        puts("unknown");
    }
}

int main(int argc, char **argv) {
    if (argc < 3) return 1;
    parse_cmd(argv[1], argv[2]);
    return 0;
}
