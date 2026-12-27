/* SPDX-License-Identifier: MIT */
/* Only read current state; never probe, set master or issue a modeset here. */
#include <stdint.h>
#include <drm/drm.h>
#include <drm/drm_mode.h>
#include <sys/ioctl.h>

int proof_dsi(int fd, unsigned id, int active) {
    struct drm_mode_modeinfo scratch;
    struct drm_mode_get_connector conn = {
        .connector_id = id, .count_modes = 1, .modes_ptr = (uintptr_t)&scratch,
    };
    if (ioctl(fd, DRM_IOCTL_MODE_GETCONNECTOR, &conn) ||
        conn.connector_type != DRM_MODE_CONNECTOR_DSI || conn.connection != 1)
        return 0;
    if (!active)
        return !conn.encoder_id;
    struct drm_mode_get_encoder enc = { .encoder_id = conn.encoder_id };
    if (!enc.encoder_id || ioctl(fd, DRM_IOCTL_MODE_GETENCODER, &enc))
        return 0;
    struct drm_mode_crtc crtc = { .crtc_id = enc.crtc_id };
    return crtc.crtc_id && !ioctl(fd, DRM_IOCTL_MODE_GETCRTC, &crtc) &&
           crtc.mode_valid && crtc.fb_id && crtc.mode.hdisplay == 4320 &&
           crtc.mode.vdisplay == 2160 && crtc.mode.vrefresh == 90;
}
