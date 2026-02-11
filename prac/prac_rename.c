#define _GNU_SOURCE
#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/syscall.h>
#include <errno.h>
#include <string.h>

int main(void) {
    const char *oldpath = "./old_dir";
    const char *newpath = "./new_dir";

    printf("Calling renameat2(\"%s\" -> \"%s\")...\n", oldpath, newpath);

    int ret = syscall(SYS_renameat2,
                      AT_FDCWD, newpath,
                      AT_FDCWD, oldpath,
                      0);   // flags = 0, 그냥 일반 rename

    if (ret == -1) {
        printf("renameat2 failed: errno=%d (%s)\n", errno, strerror(errno));
        return 1;
    }

    printf("renameat2 succeeded.\n");
    return 0;
}
