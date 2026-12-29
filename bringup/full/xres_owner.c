// SPDX-License-Identifier: MIT
// Generated actors only. No DISPLAY lookup, resource enumeration or input.
#define _GNU_SOURCE
#include <poll.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <xcb/res.h>
#include <xcb/xcb.h>

#define CHECK(x)                                                                                   \
    do {                                                                                           \
        if (!(x)) {                                                                                \
            fprintf(stderr, "actor check: %d\n", __LINE__);                                        \
            exit(1);                                                                               \
        }                                                                                          \
    } while (0)

static xcb_connection_t *open_server(unsigned display, int server) {
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    int n = snprintf(addr.sun_path + 1, sizeof(addr.sun_path) - 1, "/tmp/.X11-unix/X%u", display);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(fd >= 0 && n > 0 && (size_t)n < sizeof(addr.sun_path) - 1);
    CHECK(connect(fd, (struct sockaddr *)&addr, offsetof(struct sockaddr_un, sun_path) + 1 + n) ==
          0);
    struct ucred peer;
    socklen_t size = sizeof(peer);
    CHECK(getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &size) == 0);
    CHECK(size == sizeof(peer) && peer.pid == server && peer.uid == getuid());

    char cookie[16];
    FILE *f = fopen("cookie", "rb");
    CHECK(f && fread(cookie, 1, sizeof(cookie), f) == sizeof(cookie));
    CHECK(fclose(f) == 0);
    xcb_auth_info_t auth = {18, "MIT-MAGIC-COOKIE-1", sizeof(cookie), cookie};
    xcb_connection_t *c = xcb_connect_to_fd(fd, &auth);
    CHECK(!xcb_connection_has_error(c));
    return c;
}

static xcb_window_t window(xcb_connection_t *c) {
    xcb_screen_t *s = xcb_setup_roots_iterator(xcb_get_setup(c)).data;
    xcb_window_t id = xcb_generate_id(c);
    CHECK(id && id != UINT32_MAX);
    CHECK(!xcb_request_check(c, xcb_create_window_checked(c, XCB_COPY_FROM_PARENT, id, s->root, 0,
                                                          0, 8, 8, 0, XCB_WINDOW_CLASS_INPUT_OUTPUT,
                                                          s->root_visual, 0, NULL)));
    return id;
}

static int exists(xcb_connection_t *c, xcb_window_t id) {
    xcb_generic_error_t *err = NULL;
    xcb_get_window_attributes_reply_t *r =
        xcb_get_window_attributes_reply(c, xcb_get_window_attributes(c, id), &err);
    int ok = r != NULL;
    CHECK(ok || (err && err->error_code == XCB_WINDOW));
    free(err);
    free(r);
    return ok;
}

// XRes resolves client bits even for a destroyed window. Check existence
// separately while both generated actors hold their windows unchanged.
static unsigned owner(xcb_connection_t *c, xcb_window_t id, unsigned base) {
    CHECK(id && exists(c, id));
    xcb_res_client_id_spec_t spec = {id, XCB_RES_CLIENT_ID_MASK_LOCAL_CLIENT_PID};
    xcb_res_query_client_ids_reply_t *r =
        xcb_res_query_client_ids_reply(c, xcb_res_query_client_ids(c, 1, &spec), NULL);
    CHECK(r && r->num_ids == 1);
    xcb_res_client_id_value_t *v = xcb_res_query_client_ids_ids_iterator(r).data;
    CHECK(v->spec.client == base && v->spec.mask == spec.mask && v->length == 4);
    unsigned pid = *xcb_res_client_id_value_value(v);
    free(r);
    CHECK(pid && exists(c, id));
    return pid;
}

int main(void) {
    unsigned display, target, base;
    int server;
    while (scanf("%u%d%u%u", &display, &server, &target, &base) == 4) {
        xcb_connection_t *c = open_server(display, server);
        unsigned own = window(c), slot = xcb_get_setup(c)->resource_id_base;
        if (target) {
            xcb_res_query_version_reply_t *v =
                xcb_res_query_version_reply(c, xcb_res_query_version(c, 1, 2), NULL);
            CHECK(v && v->server_major == 1 && v->server_minor >= 2);
            free(v);
            CHECK(target != own && slot != base);
            unsigned pid = owner(c, target, base);
            CHECK(owner(c, own, slot) == (unsigned)getpid());
            CHECK(!xcb_request_check(c, xcb_destroy_window_checked(c, own)));
            CHECK(!exists(c, own));
            printf("%u\n", pid);
            xcb_disconnect(c);
            return 0;
        }
        CHECK(exists(c, own));
        printf("%u %u\n", own, slot);
        fflush(stdout);
        int action;
        CHECK(scanf("%d", &action) == 1);
        if (action == 0) {
            CHECK(exists(c, own));
            xcb_disconnect(c);
            return 0;
        }
        struct pollfd p = {xcb_get_file_descriptor(c), POLLIN, 0};
        CHECK(action == 1 && poll(&p, 1, 3000) == 1 && (p.revents & POLLHUP));
        xcb_disconnect(c);
        puts("hangup");
        fflush(stdout);
    }
    return 1;
}
