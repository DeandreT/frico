// SPDX-License-Identifier: MIT
// Guest-only children. No event writes, grabs, focus requests or KMS commits.
#include <errno.h>
#include <fcntl.h>
#include <linux/uinput.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <xcb/xcb.h>
#include <xf86drm.h>
#include <xf86drmMode.h>

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "IDLE incomplete line=%d errno=%d\n", __LINE__, errno); \
    exit(1); } } while (0)

static void producer(void)
{
    struct uinput_setup spec[] = {
        {.name = "pm8941_resin", .id = {0, 0, 0, 0}},
        {.name = "gpio-keys", .id = {BUS_HOST, 1, 1, 0x100}},
    };
    int fd[2];
    char names[2][32] = {{0}};
    for (int i = 0; i < 2; i++) {
        fd[i] = open("/dev/uinput", O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
        CHECK(fd[i] >= 0);
        CHECK(!ioctl(fd[i], UI_SET_EVBIT, EV_KEY));
        CHECK(!ioctl(fd[i], UI_SET_KEYBIT, i ? KEY_VOLUMEDOWN : KEY_VOLUMEUP));
        CHECK(!ioctl(fd[i], UI_DEV_SETUP, &spec[i]));
        CHECK(!ioctl(fd[i], UI_DEV_CREATE));
        CHECK(ioctl(fd[i], UI_GET_SYSNAME(32), names[i]) > 0);
    }
    printf("NODES %s %s\n", names[0], names[1]);
    CHECK(getchar() == 'Q');
    for (int i = 0; i < 2; i++) {
        CHECK(!ioctl(fd[i], UI_DEV_DESTROY));
        CHECK(!close(fd[i]));
    }
    puts("REMOVED");
}

static void surface(void)
{
    xcb_connection_t *x = xcb_connect(":0", NULL);
    CHECK(!xcb_connection_has_error(x));
    xcb_screen_t *s = xcb_setup_roots_iterator(xcb_get_setup(x)).data;
    CHECK(s && s->root_depth == 24 && s->width_in_pixels == 1024 && s->height_in_pixels == 768);
    xcb_window_t w = xcb_generate_id(x);
    xcb_gcontext_t gc = xcb_generate_id(x);
    CHECK(!xcb_request_check(x, xcb_create_window_checked(x, 24, w, s->root, 0, 0,
        1024, 768, 0, XCB_WINDOW_CLASS_INPUT_OUTPUT, s->root_visual, 0, NULL)));
    CHECK(!xcb_request_check(x, xcb_create_gc_checked(x, gc, w, 0, NULL)));
    CHECK(!xcb_request_check(x, xcb_map_window_checked(x, w)));
    printf("WINDOW %u\n", w);
    for (int frame = 1; frame <= 2; frame++) {
        unsigned mask;
        CHECK(scanf("%x", &mask) == 1 && mask && mask < 0xffff);
        for (int i = 0; i < 16; i++) {
            uint32_t pixel = (mask >> i) & 1 ? s->white_pixel : s->black_pixel;
            xcb_rectangle_t r = {(i % 4) * 256, (i / 4) * 192, 256, 192};
            xcb_change_gc(x, gc, XCB_GC_FOREGROUND, &pixel);
            xcb_poly_fill_rectangle(x, w, gc, 1, &r);
        }
        xcb_get_window_attributes_reply_t *a =
            xcb_get_window_attributes_reply(x, xcb_get_window_attributes(x, w), NULL);
        CHECK(a && a->map_state == XCB_MAP_STATE_VIEWABLE);
        free(a);
        xcb_generic_event_t *event;
        while ((event = xcb_poll_for_event(x))) {
            CHECK(event->response_type != 0);
            free(event);
        }
        CHECK(!xcb_connection_has_error(x));
        printf("DRAW %d %u\n", frame, w);
    }
    char end;
    CHECK(scanf(" %c", &end) == 1 && end == 'Q');
    CHECK(!xcb_request_check(x, xcb_destroy_window_checked(x, w)));
    xcb_disconnect(x);
}

static uint64_t property(int fd, uint32_t id, uint32_t type, const char *name)
{
    drmModeObjectProperties *props = drmModeObjectGetProperties(fd, id, type);
    CHECK(props);
    int found = 0;
    uint64_t value = 0;
    for (uint32_t i = 0; i < props->count_props; i++) {
        drmModePropertyRes *p = drmModeGetProperty(fd, props->props[i]);
        CHECK(p);
        if (!strcmp(name, p->name)) {
            found++;
            value = props->prop_values[i];
        }
        drmModeFreeProperty(p);
    }
    CHECK(found == 1);
    drmModeFreeObjectProperties(props);
    return value;
}

static void observe(void)
{
    int fd = open("/dev/dri/card0", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    CHECK(fd >= 0 && !drmIsMaster(fd));
    drmVersionPtr v = drmGetVersion(fd);
    CHECK(v && !strcmp(v->name, "cirrus"));
    drmFreeVersion(v);
    CHECK(!drmSetClientCap(fd, DRM_CLIENT_CAP_ATOMIC, 1));
    drmModeRes *res = drmModeGetResources(fd);
    CHECK(res && res->count_connectors == 1 && res->count_crtcs == 1);
    drmModeConnector *c = drmModeGetConnectorCurrent(fd, res->connectors[0]);
    CHECK(c && c->connection == DRM_MODE_CONNECTED && c->encoder_id &&
          c->connector_type == DRM_MODE_CONNECTOR_VGA);
    drmModeEncoder *e = drmModeGetEncoder(fd, c->encoder_id);
    CHECK(e && e->crtc_id && e->crtc_id == res->crtcs[0]);
    uint32_t crtc = e->crtc_id;
    CHECK(property(fd, c->connector_id, DRM_MODE_OBJECT_CONNECTOR, "CRTC_ID") == crtc);
    CHECK(property(fd, crtc, DRM_MODE_OBJECT_CRTC, "ACTIVE") == 1);
    drmModeCrtc *state = drmModeGetCrtc(fd, crtc);
    CHECK(state && state->mode_valid && state->mode.hdisplay == 1024 && state->mode.vdisplay == 768);
    drmModePlaneRes *planes = drmModeGetPlaneResources(fd);
    CHECK(planes && planes->count_planes == 1);
    drmModePlane *p = drmModeGetPlane(fd, planes->planes[0]);
    CHECK(p && p->crtc_id == crtc && p->fb_id);
#define PLANE(name) property(fd, p->plane_id, DRM_MODE_OBJECT_PLANE, name)
    CHECK(PLANE("type") == DRM_PLANE_TYPE_PRIMARY && PLANE("CRTC_ID") == crtc &&
          PLANE("FB_ID") == p->fb_id && !PLANE("CRTC_X") && !PLANE("CRTC_Y") &&
          PLANE("CRTC_W") == 1024 && PLANE("CRTC_H") == 768);
    CHECK(!drmIsMaster(fd));
    printf("KMS %u %u %u %u %u\n", c->connector_id, e->encoder_id, crtc, p->plane_id, p->fb_id);
    drmModeFreePlane(p);
    drmModeFreePlaneResources(planes);
    drmModeFreeCrtc(state);
    drmModeFreeEncoder(e);
    drmModeFreeConnector(c);
    drmModeFreeResources(res);
    CHECK(!close(fd));
}

int main(int argc, char **argv)
{
    setbuf(stdout, NULL);
    CHECK(argc == 2 && getuid() == 1000 && geteuid() == 1000);
    CHECK(getenv("FRICO_IDLE_DRM") && !strcmp(getenv("FRICO_IDLE_DRM"), "once"));
    char compat[32];
    int dt = open("/sys/firmware/devicetree/base/compatible", O_RDONLY | O_CLOEXEC);
    CHECK(dt >= 0 && read(dt, compat, sizeof compat) == sizeof "linux,dummy-virt" &&
          !memcmp(compat, "linux,dummy-virt", sizeof "linux,dummy-virt"));
    close(dt);
    if (!strcmp(argv[1], "producer")) producer();
    else if (!strcmp(argv[1], "surface")) surface();
    else if (!strcmp(argv[1], "observe")) observe();
    else return 2;
    return 0;
}
