// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//
// Tiny zero-dependency in-sandbox process supervisor for running genuine ARM64
// monado-service and one OpenXR client inside a single closed bwrap namespace
// (sharing only the private --tmpfs /run/monado_comp_ipc Unix socket).
// Enforces hard startup/client/shutdown timeouts and SIGTERM/SIGKILL cleanup.

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

static int64_t mono_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

static void sleep_ms(long ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

static int decode_wait_status(int st) {
    if (WIFEXITED(st)) {
        return WEXITSTATUS(st);
    }
    if (WIFSIGNALED(st)) {
        return 128 + WTERMSIG(st);
    }
    return 1;
}

static void dump_file(const char *path, const char *begin_tag, const char *end_tag) {
    printf("%s\n", begin_tag);
    int fd = open(path, O_RDONLY);
    if (fd >= 0) {
        char buf[4096];
        ssize_t n;
        while ((n = read(fd, buf, sizeof(buf))) > 0) {
            (void)fwrite(buf, 1, (size_t)n, stdout);
        }
        close(fd);
    }
    printf("\n%s\n", end_tag);
}

static void terminate_child(pid_t pid, int *out_rc) {
    if (pid <= 0) {
        return;
    }
    int st = 0;
    pid_t r = waitpid(pid, &st, WNOHANG);
    if (r == pid) {
        *out_rc = decode_wait_status(st);
        return;
    }
    int64_t grace_end = mono_ms() + 1500;
    while (mono_ms() < grace_end) {
        r = waitpid(pid, &st, WNOHANG);
        if (r == pid) {
            *out_rc = decode_wait_status(st);
            return;
        }
        sleep_ms(25);
    }
    (void)kill(pid, SIGTERM);
    int64_t term_end = mono_ms() + 2000;
    while (mono_ms() < term_end) {
        r = waitpid(pid, &st, WNOHANG);
        if (r == pid) {
            *out_rc = decode_wait_status(st);
            return;
        }
        sleep_ms(25);
    }
    (void)kill(pid, SIGKILL);
    if (waitpid(pid, &st, 0) == pid) {
        *out_rc = decode_wait_status(st);
    }
}

int main(int argc, char **argv) {
    // Usage:
    //   supervisor <socket_path> <socket_timeout_s> <client_timeout_s>
    //              <svc_argv...> -- <client_argv...>
    if (argc < 7) {
        fprintf(stderr, "supervisor: invalid arguments\n");
        return 2;
    }

    const char *sock_path = argv[1];
    long sock_timeout_ms = strtol(argv[2], NULL, 10) * 1000L;
    long client_timeout_ms = strtol(argv[3], NULL, 10) * 1000L;
    if (sock_timeout_ms <= 0 || client_timeout_ms <= 0) {
        fprintf(stderr, "supervisor: timeouts must be positive\n");
        return 2;
    }

    int sep = -1;
    for (int i = 4; i < argc; ++i) {
        if (strcmp(argv[i], "--") == 0) {
            sep = i;
            break;
        }
    }
    if (sep <= 4 || sep + 1 >= argc) {
        fprintf(stderr, "supervisor: missing '--' separator between service and client argv\n");
        return 2;
    }

    argv[sep] = NULL;
    char **svc_argv = &argv[4];
    char **cli_argv = &argv[sep + 1];

    const char *svc_log = "/tmp/frico_svc.log";
    const char *cli_out = "/tmp/frico_cli.out";
    const char *cli_err = "/tmp/frico_cli.err";

    pid_t svc_pid = fork();
    if (svc_pid < 0) {
        perror("fork service");
        return 2;
    }
    if (svc_pid == 0) {
        int devnull = open("/dev/null", O_RDONLY);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            close(devnull);
        }
        int logfd = open(svc_log, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (logfd >= 0) {
            dup2(logfd, STDOUT_FILENO);
            dup2(logfd, STDERR_FILENO);
            close(logfd);
        }
        execve(svc_argv[0], svc_argv, environ);
        perror("execve service");
        _exit(127);
    }

    bool socket_ready = false;
    bool svc_exited_early = false;
    int svc_rc = -1;
    int64_t sock_deadline = mono_ms() + sock_timeout_ms;
    while (mono_ms() < sock_deadline) {
        struct stat st;
        if (lstat(sock_path, &st) == 0 && S_ISSOCK(st.st_mode)) {
            socket_ready = true;
            // Brief settle pause so listen() is active before client connect()
            sleep_ms(100);
            break;
        }
        int wst = 0;
        pid_t r = waitpid(svc_pid, &wst, WNOHANG);
        if (r == svc_pid) {
            svc_exited_early = true;
            svc_rc = decode_wait_status(wst);
            svc_pid = -1;
            break;
        }
        sleep_ms(25);
    }

    int cli_rc = -1;
    bool cli_timed_out = false;
    if (socket_ready) {
        pid_t cli_pid = fork();
        if (cli_pid == 0) {
            int devnull = open("/dev/null", O_RDONLY);
            if (devnull >= 0) {
                dup2(devnull, STDIN_FILENO);
                close(devnull);
            }
            int outfd = open(cli_out, O_WRONLY | O_CREAT | O_TRUNC, 0600);
            int errfd = open(cli_err, O_WRONLY | O_CREAT | O_TRUNC, 0600);
            if (outfd >= 0) {
                dup2(outfd, STDOUT_FILENO);
                close(outfd);
            }
            if (errfd >= 0) {
                dup2(errfd, STDERR_FILENO);
                close(errfd);
            }
            execve(cli_argv[0], cli_argv, environ);
            perror("execve client");
            _exit(127);
        }
        if (cli_pid > 0) {
            int64_t cli_deadline = mono_ms() + client_timeout_ms;
            int wst = 0;
            bool done = false;
            while (mono_ms() < cli_deadline) {
                pid_t r = waitpid(cli_pid, &wst, WNOHANG);
                if (r == cli_pid) {
                    cli_rc = decode_wait_status(wst);
                    done = true;
                    break;
                }
                sleep_ms(25);
            }
            if (!done) {
                cli_timed_out = true;
                (void)kill(cli_pid, SIGKILL);
                if (waitpid(cli_pid, &wst, 0) == cli_pid) {
                    cli_rc = decode_wait_status(wst);
                }
            }
        }
    }

    if (svc_pid > 0) {
        terminate_child(svc_pid, &svc_rc);
    }

    printf("FRICO_SVC_SOCKET_READY=%d\n", socket_ready ? 1 : 0);
    printf("FRICO_SVC_EXITED_EARLY=%d\n", svc_exited_early ? 1 : 0);
    printf("FRICO_SVC_RC=%d\n", svc_rc);
    printf("FRICO_CLI_RC=%d\n", cli_rc);
    printf("FRICO_CLI_TIMED_OUT=%d\n", cli_timed_out ? 1 : 0);
    dump_file(cli_out, "FRICO_CLI_STDOUT_BEGIN", "FRICO_CLI_STDOUT_END");
    dump_file(cli_err, "FRICO_CLI_STDERR_BEGIN", "FRICO_CLI_STDERR_END");
    dump_file(svc_log, "FRICO_SVC_LOG_BEGIN", "FRICO_SVC_LOG_END");
    fflush(stdout);
    return 0;
}
