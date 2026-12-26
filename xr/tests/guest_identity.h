// SPDX-License-Identifier: MIT
// Test-only Linux transport inside the ARM64 mock. PID 1 controls the
// property return barrier independently of the supervisor and its children.
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

static int identity_test_connect(void) {
    const struct sockaddr_un addr = {
        .sun_family = AF_UNIX, .sun_path = "/run/user/1000/monado_comp_ipc"
    };
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    const struct timeval bound = {.tv_sec = 80};
    if (fd < 0 || setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &bound, sizeof(bound)) ||
        connect(fd, (const struct sockaddr *)&addr, sizeof(addr))) abort();
    return fd;
}

static void guest_properties(int fd, const MockProfile *p, const XrSystemProperties *props) {
    char report[128] = {0};
    if (strcmp(p->runtime_name, "Monado(XRT) by Collabora et al 'v25.1.0'")) abort();
    if (props) {
        const char *expected = !strcmp(p->id, "monado_simulated_hmd")
            ? "Monado: Simulated HMD" : "Monado: PICO 4";
        if (strcmp(props->systemName, expected)) abort();
        snprintf(report, sizeof(report), "%s %u%u", p->id,
                 props->trackingProperties.orientationTracking,
                 props->trackingProperties.positionTracking);
    } else {
        snprintf(report, sizeof(report), "%s error", p->id);
    }
    char release = 0;
    if (write(fd, report, sizeof(report)) != (ssize_t)sizeof(report) ||
        read(fd, &release, 1) != 1 || release != 'G') abort();
}

static void identity_test_close(int fd) {
    if (close(fd)) abort();
    FILE *receipt = fopen("/run/user/1000/destroyed", "wx");
    if (!receipt || fprintf(receipt, "%d", (int)getpid()) <= 0 || fclose(receipt)) abort();
}
