/* SPDX-License-Identifier: MIT */
/* Run the production KMS reader against an in-memory DRM ioctl fixture. */
#include <assert.h>
#include <sys/ioctl.h>
static int mock(int fd, unsigned long op, void *data);
#define ioctl mock
#include "../native/src/proof/kms.c"
#undef ioctl

enum scenario {
    IDLE, ALTERNATE, DESIGNATED, DISCONNECTED, WRONG_ROUTE, WRONG_PLANE, OVERLAY,
    DISABLED, INVALID_MODE, SMALL, BAD_SYNC, INTERLACED, SLOW, FALSE_RATE,
    MISSING_FB, OFFSET, CROPPED, TWO, CHANGED, HIDDEN, TOO_MANY, READ_ERROR, NO_CAP
};
static enum scenario test;
static int visible;
static const char *names[] = {
    "CRTC_ID", "ACTIVE", "type", "FB_ID", "CRTC_X", "CRTC_Y", "CRTC_W", "CRTC_H"
};

static int mock(int fd, unsigned long op, void *data) {
    assert(fd == 42);
    switch (op) {
    case DRM_IOCTL_SET_CLIENT_CAP: {
        struct drm_set_client_cap *cap = data;
        assert(test != IDLE && cap->capability == DRM_CLIENT_CAP_ATOMIC && cap->value == 1);
        visible = 1;
        return test == NO_CAP ? -1 : 0;
    }
    case DRM_IOCTL_MODE_GETCONNECTOR: {
        struct drm_mode_get_connector *c = data;
        assert(c->connector_id == 7 && c->count_modes == 1 && c->modes_ptr);
        c->connector_type = DRM_MODE_CONNECTOR_DSI;
        c->connection = test == DISCONNECTED ? 2 : 1;
        c->encoder_id = test == IDLE ? 0 : 8;
        return 0;
    }
    case DRM_IOCTL_MODE_GETENCODER: {
        struct drm_mode_get_encoder *e = data;
        assert(e->encoder_id == 8);
        e->crtc_id = 9;
        return 0;
    }
    case DRM_IOCTL_MODE_GETCRTC: {
        struct drm_mode_crtc *c = data;
        assert(c->crtc_id == 9);
        c->fb_id = test == DESIGNATED || test == WRONG_PLANE ? 41 : 0;
        c->mode_valid = test != INVALID_MODE;
        c->mode = (struct drm_mode_modeinfo){
            .clock = 907932, .hdisplay = test == SMALL ? 2160 : 4320,
            .hsync_start = 4428, .hsync_end = test == BAD_SYNC ? 4428 : 4468,
            .htotal = 4534, .vdisplay = 2160, .vsync_start = 2217,
            .vsync_end = 2221, .vtotal = 2225, .vrefresh = 90,
            .flags = test == INTERLACED ? DRM_MODE_FLAG_INTERLACE : 0,
        };
        if (test == SLOW || test == FALSE_RATE) {
            c->mode.vsync_start = 2773;
            c->mode.vsync_end = 2777;
            c->mode.vtotal = 2781;
            c->mode.vrefresh = test == FALSE_RATE ? 90 : 72;
        }
        return 0;
    }
    case DRM_IOCTL_MODE_GETPLANERESOURCES: {
        struct drm_mode_get_plane_res *r = data;
        assert(visible && r->count_planes >= 2);
        uint32_t *ids = (void *)(uintptr_t)r->plane_id_ptr;
        ids[0] = 10;
        ids[1] = 11;
        r->count_planes = test == TOO_MANY ? 33 : 2;
        return 0;
    }
    case DRM_IOCTL_MODE_GETPLANE: {
        struct drm_mode_get_plane *p = data;
        if (test == READ_ERROR && p->plane_id == 11)
            return -1;
        if (test == TWO || p->plane_id == (test == DESIGNATED ? 10u : 11u)) {
            p->crtc_id = test == WRONG_PLANE ? 99 : 9;
            p->fb_id = test == MISSING_FB ? 0 : 41;
        }
        return 0;
    }
    case DRM_IOCTL_MODE_OBJ_GETPROPERTIES: {
        struct drm_mode_obj_get_properties *r = data;
        assert(visible && r->count_props >= 8);
        uint32_t *ids = (void *)(uintptr_t)r->props_ptr;
        uint64_t *values = (void *)(uintptr_t)r->prop_values_ptr;
        const uint64_t props[] = {
            9, test != DISABLED, test != OVERLAY, test == MISSING_FB ? 0 : 41,
            test == OFFSET, 0, test == CROPPED ? 2160 : 4320, 2160
        };
        r->count_props = 1;
        if (r->obj_type == DRM_MODE_OBJECT_CONNECTOR) {
            assert(r->obj_id == 7);
            ids[0] = 100;
            values[0] = test == WRONG_ROUTE ? 99 : 9;
        } else if (r->obj_type == DRM_MODE_OBJECT_CRTC) {
            assert(r->obj_id == 9);
            ids[0] = 101;
            values[0] = props[1];
            if (test == HIDDEN)
                r->count_props = 0;
        } else {
            assert(r->obj_type == DRM_MODE_OBJECT_PLANE);
            r->count_props = 7;
            for (unsigned i = 0; i < 7; ++i) {
                unsigned index = i ? i + 1 : 0;
                ids[i] = 100 + index;
                values[i] = props[index];
            }
            if (test == CHANGED)
                values[2]++;
        }
        return 0;
    }
    case DRM_IOCTL_MODE_GETPROPERTY: {
        struct drm_mode_get_property *p = data;
        assert(p->prop_id >= 100 && p->prop_id < 108);
        strcpy(p->name, names[p->prop_id - 100]);
        return 0;
    }
    default:
        assert(0 && "unexpected DRM operation");
        return -1;
    }
}

static void check(enum scenario scenario, int result, int legacy) {
    test = scenario;
    visible = 0;
    uint8_t fb = 255;
    assert(proof_dsi(42, 7, scenario != IDLE, &fb) == result);
    assert(fb == legacy);
}

int main(void) {
    check(IDLE, OK, 0);
    check(ALTERNATE, OK, 1);
    check(DESIGNATED, OK, 2);
    check(DISCONNECTED, ROUTE, 0);
    check(WRONG_ROUTE, ROUTE, 1);
    check(WRONG_PLANE, ABSENT, 2);
    check(OVERLAY, ABSENT, 1);
    check(DISABLED, INACTIVE, 1);
    check(INVALID_MODE, NO_MODE, 1);
    check(SMALL, GEOMETRY, 1);
    check(BAD_SYNC, TIMING, 1);
    check(INTERLACED, TIMING, 1);
    check(SLOW, REFRESH, 1);
    check(FALSE_RATE, REFRESH, 1);
    check(MISSING_FB, NO_FB, 1);
    check(OFFSET, DESTINATION, 1);
    check(CROPPED, DESTINATION, 1);
    check(TWO, AMBIGUOUS, 1);
    check(CHANGED, AMBIGUOUS, 1);
    check(HIDDEN, UNAVAILABLE, 1);
    check(TOO_MANY, UNAVAILABLE, 1);
    check(READ_ERROR, UNAVAILABLE, 1);
    check(NO_CAP, UNAVAILABLE, 0);
}
