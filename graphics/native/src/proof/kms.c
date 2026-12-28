/* SPDX-License-Identifier: MIT */
/* Only read current state; never probe, set master or issue a modeset here. */
#include <stdint.h>
#include <drm/drm.h>
#include <drm/drm_mode.h>
#include <sys/ioctl.h>
#include <string.h>
#include "../../../src/frico_pico4_gfx.h"

/* FRICO_PRESENT_V2 kms field. The legacy primary is diagnostic only. */
enum result {
    OK = 1,
    UNAVAILABLE,
    ROUTE,
    INACTIVE,
    GEOMETRY,
    TIMING,
    ABSENT,
    AMBIGUOUS,
    NO_FB,
    DESTINATION,
    NO_MODE,
    REFRESH
};

struct field {
    const char *name;
    uint64_t value;
    int seen;
};

/* One bounded value snapshot per object. Resolve names on this device;
 * property IDs aren't ABI constants. Never accept a truncated list. */
static int properties(int fd, unsigned object, unsigned type, struct field *want) {
    uint32_t ids[64];
    uint64_t values[64];
    struct drm_mode_obj_get_properties list = {
        .obj_id = object,
        .obj_type = type,
        .count_props = 64,
        .props_ptr = (uintptr_t)ids,
        .prop_values_ptr = (uintptr_t)values,
    };
    if (ioctl(fd, DRM_IOCTL_MODE_OBJ_GETPROPERTIES, &list) || list.count_props > 64)
        return UNAVAILABLE;
    for (unsigned i = 0; i < list.count_props; ++i) {
        struct drm_mode_get_property prop = {.prop_id = ids[i]};
        if (ioctl(fd, DRM_IOCTL_MODE_GETPROPERTY, &prop))
            return UNAVAILABLE;
        for (struct field *f = want; f->name; ++f) {
            if (strncmp(prop.name, f->name, sizeof(prop.name)))
                continue;
            if (f->seen)
                return AMBIGUOUS;
            f->seen = 1;
            f->value = values[i];
        }
    }
    for (struct field *f = want; f->name; ++f)
        if (!f->seen)
            return UNAVAILABLE;
    return OK;
}

static int routed_primary(int fd, unsigned crtc) {
    uint32_t ids[32];
    struct drm_mode_get_plane_res list = {
        .plane_id_ptr = (uintptr_t)ids,
        .count_planes = 32,
    };
    if (ioctl(fd, DRM_IOCTL_MODE_GETPLANERESOURCES, &list) || list.count_planes > 32)
        return UNAVAILABLE;
    int result = ABSENT;
    for (unsigned i = 0; i < list.count_planes; ++i) {
        struct drm_mode_get_plane plane = {.plane_id = ids[i]};
        if (ioctl(fd, DRM_IOCTL_MODE_GETPLANE, &plane))
            return UNAVAILABLE;
        if (plane.crtc_id != crtc)
            continue;
        struct field fields[] = {
            {.name = "type"},   {.name = "CRTC_ID"}, {.name = "FB_ID"},  {.name = "CRTC_X"},
            {.name = "CRTC_Y"}, {.name = "CRTC_W"},  {.name = "CRTC_H"}, {0}};
        int rc = properties(fd, ids[i], DRM_MODE_OBJECT_PLANE, fields);
        if (rc != OK)
            return rc;
        if (fields[1].value != crtc || fields[2].value != plane.fb_id)
            return AMBIGUOUS;
        if (fields[0].value != 1) /* DRM_PLANE_TYPE_PRIMARY */
            continue;
        if (result != ABSENT)
            return AMBIGUOUS;
        if (!plane.fb_id)
            result = NO_FB;
        else if (fields[3].value || fields[4].value ||
                 fields[5].value != FRICO_PICO4_SURFACE_WIDTH ||
                 fields[6].value != FRICO_PICO4_SURFACE_HEIGHT)
            result = DESTINATION;
        else
            result = OK;
    }
    return result;
}

static int native_mode(const struct drm_mode_modeinfo *m) {
    if (m->hdisplay != FRICO_PICO4_SURFACE_WIDTH || m->vdisplay != FRICO_PICO4_SURFACE_HEIGHT)
        return GEOMETRY;
    if (!m->clock ||
        !(m->hdisplay < m->hsync_start && m->hsync_start < m->hsync_end &&
          m->hsync_end < m->htotal && m->vdisplay < m->vsync_start &&
          m->vsync_start < m->vsync_end && m->vsync_end < m->vtotal) ||
        m->vscan > 1 || m->hskew ||
        (m->flags & (DRM_MODE_FLAG_INTERLACE | DRM_MODE_FLAG_DBLSCAN | DRM_MODE_FLAG_DBLCLK |
                     DRM_MODE_FLAG_CLKDIV2 | DRM_MODE_FLAG_3D_MASK)))
        return TIMING;
    uint64_t pixels = (uint64_t)m->htotal * m->vtotal;
    if (m->vrefresh != 90 || ((uint64_t)m->clock * 1000 + pixels / 2) / pixels != 90)
        return REFRESH;
    /* Require the bonded Sharp 90 Hz mode, even if a different clock rounds to 90. */
    return m->clock == FRICO_PICO4_CLOCK_KHZ && m->htotal == FRICO_PICO4_HTOTAL &&
                   m->hsync_start == FRICO_PICO4_HSYNC_START &&
                   m->hsync_end == FRICO_PICO4_HSYNC_END &&
                   m->vtotal == FRICO_PICO4_VTOTAL_90 &&
                   m->vsync_start == FRICO_PICO4_VSYNC_START_90 &&
                   m->vsync_end == FRICO_PICO4_VSYNC_END_90
               ? OK
               : TIMING;
}

int proof_dsi(int fd, unsigned id, int active, uint8_t *legacy) {
    *legacy = 0;
    /* File-local visibility only. ATOMIC implies UNIVERSAL_PLANES. Mesa
     * uses a dup of this file; never disable capabilities on it. */
    struct drm_set_client_cap cap = {.capability = DRM_CLIENT_CAP_ATOMIC, .value = 1};
    if (active && ioctl(fd, DRM_IOCTL_SET_CLIENT_CAP, &cap))
        return UNAVAILABLE;
    struct drm_mode_modeinfo scratch;
    struct drm_mode_get_connector conn = {
        .connector_id = id,
        .count_modes = 1,
        .modes_ptr = (uintptr_t)&scratch,
    };
    if (ioctl(fd, DRM_IOCTL_MODE_GETCONNECTOR, &conn))
        return UNAVAILABLE;
    if (conn.connector_type != DRM_MODE_CONNECTOR_DSI || conn.connection != 1)
        return ROUTE;
    if (!active)
        return conn.encoder_id ? ROUTE : OK;
    if (!conn.encoder_id)
        return ROUTE;
    struct drm_mode_get_encoder enc = {.encoder_id = conn.encoder_id};
    if (ioctl(fd, DRM_IOCTL_MODE_GETENCODER, &enc))
        return UNAVAILABLE;
    if (!enc.crtc_id)
        return ROUTE;
    struct drm_mode_crtc crtc = {.crtc_id = enc.crtc_id};
    if (ioctl(fd, DRM_IOCTL_MODE_GETCRTC, &crtc))
        return UNAVAILABLE;
    *legacy = crtc.fb_id ? 2 : 1;
    struct field route[] = {{.name = "CRTC_ID"}, {0}};
    int rc = properties(fd, id, DRM_MODE_OBJECT_CONNECTOR, route);
    if (rc != OK)
        return rc;
    if (route[0].value != enc.crtc_id)
        return ROUTE;
    struct field state[] = {{.name = "ACTIVE"}, {0}};
    rc = properties(fd, enc.crtc_id, DRM_MODE_OBJECT_CRTC, state);
    if (rc != OK)
        return rc;
    if (state[0].value != 1)
        return INACTIVE;
    if (!crtc.mode_valid)
        return NO_MODE;
    rc = native_mode(&crtc.mode);
    return rc == OK ? routed_primary(fd, enc.crtc_id) : rc;
}
