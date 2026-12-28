// SPDX-License-Identifier: MIT
// Guest-only parent for the offline VR session. Report the kernel wait
// status of orphaned VR processes without attaching to the runtime.
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

int main(void) {
    setbuf(stdout, NULL);
    if (access("/run/frico-display-guest", F_OK) || getuid() != 1000 ||
        prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0))
        return 20;
    pid_t child = fork();
    if (child < 0)
        return 21;
    if (!child) {
        execl("/bin/bash", "bash", "/run/session", NULL);
        _exit(22);
    }
    int result = 23;
    for (;;) {
        siginfo_t event = {0};
        if (waitid(P_ALL, 0, &event, WEXITED | WNOWAIT)) {
            if (errno == EINTR)
                continue;
            return errno == ECHILD ? result : 24;
        }
        char path[64], name[64] = {0};
        snprintf(path, sizeof(path), "/proc/%d/comm", event.si_pid);
        FILE *file = fopen(path, "r");
        if (file) {
            if (!fgets(name, sizeof(name), file))
                name[0] = 0;
            fclose(file);
            name[strcspn(name, "\n")] = 0;
        }
        if (!strcmp(name, "vrserver") || !strcmp(name, "vrcompositor")) {
            struct timespec now;
            if (access("/run/trace-display", F_OK) == 0 && !clock_gettime(CLOCK_MONOTONIC, &now))
                printf("BOOT-REAP %s %lld%09ld\n", name, (long long)now.tv_sec, now.tv_nsec);
            if (access("/run/selection.py", F_OK) == 0)
                printf("FRAME-CHILD %s pid=%d\n", name, event.si_pid);
            printf("FRAME-REAP %s code=%d status=%d\n", name, event.si_code, event.si_status);
        }
        if (waitpid(event.si_pid, NULL, 0) < 0)
            return 25;
        if (event.si_pid == child) {
            result = event.si_code == CLD_EXITED ? event.si_status : 26;
            alarm(10);
        }
    }
}
