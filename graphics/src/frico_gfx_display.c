/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2026 Deandre Thomas and Frico contributors */
/*
 * Display mode readers (all opt-in; never invoked automatically):
 *   1. Linux DRM sysfs connector reader (/sys/class/drm or offline fixture;
 *      does not open a /dev/dri/cardN device node)
 *   2. Offline mode-timing descriptor file reader
 *   3. Opt-in read-only Linux DRM UAPI ioctl reader (O_RDONLY, probe-free
 *      GETCONNECTOR; never issues SETMASTER/SETCRTC/ATOMIC, though on Linux the
 *      first opener of a primary /dev/dri/cardN node with no active master may
 *      implicitly hold DRM master until closed)
 */

#define _POSIX_C_SOURCE 200809L

#include "frico_pico4_gfx.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef __linux__
#include <drm/drm.h>
#include <drm/drm_mode.h>
_Static_assert(DRM_MODE_CONNECTOR_DSI == FRICO_DRM_CONNECTOR_TYPE_DSI,
               "DRM_MODE_CONNECTOR_DSI mismatch with Linux DRM UAPI");
#endif

static void copy_str(char *dst, size_t dst_cap, const char *src) {
    if (!dst || dst_cap == 0u) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= dst_cap) {
        n = dst_cap - 1u;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static void trim_line(char *s) {
    if (!s) {
        return;
    }
    size_t len = strlen(s);
    while (len > 0u && (s[len - 1u] == '\n' || s[len - 1u] == '\r' ||
                        s[len - 1u] == ' ' || s[len - 1u] == '\t')) {
        s[--len] = '\0';
    }
    size_t start = 0u;
    while (s[start] == ' ' || s[start] == '\t') {
        ++start;
    }
    if (start > 0u) {
        memmove(s, s + start, len - start + 1u);
    }
}

static bool read_first_line(const char *path, char *buf, size_t cap) {
    FILE *fp = fopen(path, "r");
    if (!fp) {
        return false;
    }
    bool ok = (fgets(buf, (int)cap, fp) != NULL);
    fclose(fp);
    if (ok) {
        trim_line(buf);
    }
    return ok;
}

static bool parse_sysfs_mode_line(const char *line, FricoDisplayMode *out) {
    if (!line || !out || *line == '\0') {
        return false;
    }
    memset(out, 0, sizeof(*out));
    copy_str(out->name, sizeof(out->name), line);

    /* Skip optional DRM mode prefix such as "U:" or "D:". */
    const char *p = line;
    if (isalpha((unsigned char)p[0]) && p[1] == ':') {
        p += 2;
    }

    unsigned long w = 0u;
    unsigned long h = 0u;
    char *end = NULL;
    w = strtoul(p, &end, 10);
    if (end == p || (*end != 'x' && *end != 'X')) {
        return false;
    }
    p = end + 1;
    h = strtoul(p, &end, 10);
    if (end == p || w == 0u || h == 0u || w > 65535u || h > 65535u) {
        return false;
    }
    out->hdisplay = (uint32_t)w;
    out->vdisplay = (uint32_t)h;

    /* Optional refresh suffix: "@90", "@72.006", "p-90", "p90". */
    p = end;
    if (*p == 'p' || *p == 'i') {
        ++p;
    }
    if (*p == '@' || *p == '-') {
        ++p;
    }
    if (isdigit((unsigned char)*p)) {
        char *rend = NULL;
        double hz = strtod(p, &rend);
        if (rend != p && hz > 1.0 && hz < 1000.0) {
            out->refresh_mhz = (uint32_t)(hz * 1000.0 + 0.5);
        }
    }
    return true;
}

static uint32_t connector_type_from_name(const char *name) {
    if (!name) {
        return 0u;
    }
    if (strstr(name, "-DSI-") != NULL || strncmp(name, "DSI", 3) == 0) {
        return FRICO_DRM_CONNECTOR_TYPE_DSI;
    }
    return 0u;
}

static void extract_card_driver_sysfs(const char *sysfs_dir, const char *card_prefix,
                                      char *driver_out, size_t driver_cap) {
    char path[PATH_MAX];
    char line[256];
    driver_out[0] = '\0';

    /* 1. Try <sysfs_dir>/<card>/device/uevent -> DRIVER=<name> */
    if (snprintf(path, sizeof(path), "%s/%s/device/uevent", sysfs_dir, card_prefix) < (int)sizeof(path)) {
        FILE *fp = fopen(path, "r");
        if (fp) {
            while (fgets(line, sizeof(line), fp) != NULL) {
                trim_line(line);
                if (strncmp(line, "DRIVER=", 7) == 0 && line[7] != '\0') {
                    copy_str(driver_out, driver_cap, line + 7);
                    break;
                }
            }
            fclose(fp);
        }
    }
    if (driver_out[0] != '\0') {
        return;
    }

    /* 2. Fallback: <sysfs_dir>/<card>/device/driver symlink basename */
    if (snprintf(path, sizeof(path), "%s/%s/device/driver", sysfs_dir, card_prefix) < (int)sizeof(path)) {
        char target[PATH_MAX];
        ssize_t n = readlink(path, target, sizeof(target) - 1u);
        if (n > 0) {
            target[n] = '\0';
            const char *slash = strrchr(target, '/');
            copy_str(driver_out, driver_cap, slash ? (slash + 1) : target);
        }
    }
}

bool frico_gfx_read_drm_sysfs(const char *sysfs_dir, FricoDisplayModeList *out, char *err, size_t err_cap) {
    if (!sysfs_dir || !out) {
        if (err && err_cap) {
            snprintf(err, err_cap, "invalid arguments to frico_gfx_read_drm_sysfs");
        }
        return false;
    }
    memset(out, 0, sizeof(*out));
    copy_str(out->source, sizeof(out->source), "drm_sysfs");

    DIR *dir = opendir(sysfs_dir);
    if (!dir) {
        if (err && err_cap) {
            snprintf(err, err_cap, "cannot open DRM sysfs dir '%s': %s", sysfs_dir, strerror(errno));
        }
        return false;
    }

    char best_dsi[256] = {0};
    char best_other[256] = {0};
    struct dirent *ent = NULL;
    while ((ent = readdir(dir)) != NULL) {
        const char *name = ent->d_name;
        if (strncmp(name, "card", 4) != 0) {
            continue;
        }
        const char *dash = strchr(name, '-');
        if (!dash) {
            continue;
        }
        /* Confirm entry is a connector directory containing status or modes. */
        char probe_path[PATH_MAX];
        if (snprintf(probe_path, sizeof(probe_path), "%s/%s/status", sysfs_dir, name) >= (int)sizeof(probe_path)) {
            continue;
        }
        struct stat st;
        if (stat(probe_path, &st) != 0) {
            continue;
        }
        if (strstr(name, "-DSI-") != NULL) {
            if (best_dsi[0] == '\0' || strcmp(name, best_dsi) < 0) {
                copy_str(best_dsi, sizeof(best_dsi), name);
            }
        } else if (best_other[0] == '\0' || strcmp(name, best_other) < 0) {
            copy_str(best_other, sizeof(best_other), name);
        }
    }
    closedir(dir);

    const char *chosen = best_dsi[0] ? best_dsi : best_other;
    if (!chosen || chosen[0] == '\0') {
        if (err && err_cap) {
            snprintf(err, err_cap, "no DRM connector entries found under '%s'", sysfs_dir);
        }
        return false;
    }

    copy_str(out->connector_name, sizeof(out->connector_name), chosen);
    out->connector_type = connector_type_from_name(chosen);

    char card_prefix[64] = {0};
    const char *dash = strchr(chosen, '-');
    if (dash && (size_t)(dash - chosen) < sizeof(card_prefix)) {
        memcpy(card_prefix, chosen, (size_t)(dash - chosen));
        card_prefix[dash - chosen] = '\0';
        extract_card_driver_sysfs(sysfs_dir, card_prefix, out->driver_name, sizeof(out->driver_name));
    }

    char path[PATH_MAX];
    char line[256];
    if (snprintf(path, sizeof(path), "%s/%s/status", sysfs_dir, chosen) < (int)sizeof(path)) {
        if (read_first_line(path, line, sizeof(line))) {
            copy_str(out->connection_status, sizeof(out->connection_status), line);
        }
    }

    if (snprintf(path, sizeof(path), "%s/%s/modes", sysfs_dir, chosen) < (int)sizeof(path)) {
        FILE *fp = fopen(path, "r");
        if (fp) {
            while (out->mode_count < FRICO_MAX_DISPLAY_MODES && fgets(line, sizeof(line), fp) != NULL) {
                trim_line(line);
                if (line[0] == '\0' || line[0] == '#') {
                    continue;
                }
                FricoDisplayMode m;
                if (parse_sysfs_mode_line(line, &m)) {
                    if (out->mode_count == 0u) {
                        m.preferred = true;
                    }
                    out->modes[out->mode_count++] = m;
                }
            }
            fclose(fp);
        }
    }

    out->populated = true;
    return true;
}

static bool parse_four_u32(const char *s, uint32_t out[4]) {
    unsigned int a = 0u, b = 0u, c = 0u, d = 0u;
    if (sscanf(s, "%u,%u,%u,%u", &a, &b, &c, &d) != 4) {
        return false;
    }
    out[0] = (uint32_t)a;
    out[1] = (uint32_t)b;
    out[2] = (uint32_t)c;
    out[3] = (uint32_t)d;
    return true;
}

bool frico_gfx_read_modes_file(const char *path, FricoDisplayModeList *out, char *err, size_t err_cap) {
    if (!path || !out) {
        if (err && err_cap) {
            snprintf(err, err_cap, "invalid arguments to frico_gfx_read_modes_file");
        }
        return false;
    }
    memset(out, 0, sizeof(*out));
    copy_str(out->source, sizeof(out->source), "modes_file");

    FILE *fp = fopen(path, "r");
    if (!fp) {
        if (err && err_cap) {
            snprintf(err, err_cap, "cannot open modes file '%s': %s", path, strerror(errno));
        }
        return false;
    }

    char line[512];
    while (fgets(line, sizeof(line), fp) != NULL) {
        trim_line(line);
        if (line[0] == '\0' || line[0] == '#') {
            continue;
        }
        if (strncmp(line, "driver=", 7) == 0) {
            copy_str(out->driver_name, sizeof(out->driver_name), line + 7);
        } else if (strncmp(line, "connector=", 10) == 0) {
            copy_str(out->connector_name, sizeof(out->connector_name), line + 10);
            if (out->connector_type == 0u) {
                out->connector_type = connector_type_from_name(out->connector_name);
            }
        } else if (strncmp(line, "connector_type=", 15) == 0) {
            if (strcmp(line + 15, "DSI") == 0 || strcmp(line + 15, "16") == 0) {
                out->connector_type = FRICO_DRM_CONNECTOR_TYPE_DSI;
            } else {
                out->connector_type = (uint32_t)strtoul(line + 15, NULL, 10);
            }
        } else if (strncmp(line, "status=", 7) == 0) {
            copy_str(out->connection_status, sizeof(out->connection_status), line + 7);
        } else if (strncmp(line, "size_mm=", 8) == 0) {
            unsigned int mw = 0u, mh = 0u;
            if (sscanf(line + 8, "%ux%u", &mw, &mh) == 2) {
                out->mm_width = (uint32_t)mw;
                out->mm_height = (uint32_t)mh;
            }
        } else if (strncmp(line, "mode ", 5) == 0 && out->mode_count < FRICO_MAX_DISPLAY_MODES) {
            FricoDisplayMode m;
            memset(&m, 0, sizeof(m));
            bool got_h = false;
            bool got_v = false;

            char *saveptr = NULL;
            char *tok = strtok_r(line + 5, " \t", &saveptr);
            while (tok != NULL) {
                if (strncmp(tok, "name=", 5) == 0) {
                    copy_str(m.name, sizeof(m.name), tok + 5);
                } else if (strncmp(tok, "clock_khz=", 10) == 0) {
                    m.clock_khz = (uint32_t)strtoul(tok + 10, NULL, 10);
                } else if (strncmp(tok, "h=", 2) == 0) {
                    uint32_t vals[4];
                    if (parse_four_u32(tok + 2, vals)) {
                        m.hdisplay = vals[0];
                        m.hsync_start = vals[1];
                        m.hsync_end = vals[2];
                        m.htotal = vals[3];
                        got_h = true;
                    }
                } else if (strncmp(tok, "v=", 2) == 0) {
                    uint32_t vals[4];
                    if (parse_four_u32(tok + 2, vals)) {
                        m.vdisplay = vals[0];
                        m.vsync_start = vals[1];
                        m.vsync_end = vals[2];
                        m.vtotal = vals[3];
                        got_v = true;
                    }
                } else if (strncmp(tok, "size=", 5) == 0) {
                    unsigned int w = 0u, h = 0u;
                    if (sscanf(tok + 5, "%ux%u", &w, &h) == 2) {
                        m.hdisplay = (uint32_t)w;
                        m.vdisplay = (uint32_t)h;
                    }
                } else if (strncmp(tok, "refresh_mhz=", 12) == 0) {
                    m.refresh_mhz = (uint32_t)strtoul(tok + 12, NULL, 10);
                } else if (strncmp(tok, "preferred=", 10) == 0) {
                    m.preferred = (strcmp(tok + 10, "1") == 0 || strcmp(tok + 10, "true") == 0);
                }
                tok = strtok_r(NULL, " \t", &saveptr);
            }

            if (got_h && got_v && m.clock_khz > 0u) {
                m.has_full_timings = true;
                if (m.refresh_mhz == 0u) {
                    m.refresh_mhz = frico_gfx_compute_refresh_mhz(m.clock_khz, m.htotal, m.vtotal);
                }
            }
            if (m.hdisplay > 0u && m.vdisplay > 0u) {
                if (m.name[0] == '\0') {
                    snprintf(m.name, sizeof(m.name), "%ux%u", m.hdisplay, m.vdisplay);
                }
                out->modes[out->mode_count++] = m;
            }
        }
    }
    fclose(fp);

    out->populated = true;
    return true;
}

#ifdef __linux__
static const char *drm_conn_status_name(uint32_t conn) {
    switch (conn) {
    case 1u: return "connected";
    case 2u: return "disconnected";
    case 3u:
    default: return "unknown";
    }
}

bool frico_gfx_read_drm_card_readonly(const char *card_path, FricoDisplayModeList *out, char *err, size_t err_cap) {
    if (!card_path || !out) {
        if (err && err_cap) {
            snprintf(err, err_cap, "invalid arguments to frico_gfx_read_drm_card_readonly");
        }
        return false;
    }
    memset(out, 0, sizeof(*out));
    copy_str(out->source, sizeof(out->source), "drm_uapi_readonly");

    /*
     * Open O_RDONLY and issue only read-only query ioctls (no SETMASTER/SETCRTC/ATOMIC).
     * Note: on Linux, the first opener of a primary /dev/dri/cardN node when no master is
     * active may implicitly become DRM master until this fd is closed immediately below.
     */
    int fd = open(card_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (err && err_cap) {
            snprintf(err, err_cap, "cannot open DRM device '%s' read-only: %s", card_path, strerror(errno));
        }
        return false;
    }

    /* 1. Kernel driver identity via DRM_IOCTL_VERSION. */
    struct drm_version ver;
    memset(&ver, 0, sizeof(ver));
    char drv_buf[64] = {0};
    ver.name_len = sizeof(drv_buf) - 1u;
    ver.name = drv_buf;
    if (ioctl(fd, DRM_IOCTL_VERSION, &ver) == 0) {
        size_t n = ver.name_len < sizeof(drv_buf) - 1u ? ver.name_len : sizeof(drv_buf) - 1u;
        drv_buf[n] = '\0';
        copy_str(out->driver_name, sizeof(out->driver_name), drv_buf);
    }

    /* 2. Enumerate connectors via DRM_IOCTL_MODE_GETRESOURCES. */
    struct drm_mode_card_res res;
    memset(&res, 0, sizeof(res));
    if (ioctl(fd, DRM_IOCTL_MODE_GETRESOURCES, &res) != 0) {
        int e = errno;
        close(fd);
        if (err && err_cap) {
            snprintf(err, err_cap, "DRM_IOCTL_MODE_GETRESOURCES failed on '%s': %s", card_path, strerror(e));
        }
        return false;
    }
    if (res.count_connectors == 0u) {
        close(fd);
        if (err && err_cap) {
            snprintf(err, err_cap, "DRM device '%s' exposes zero connectors", card_path);
        }
        return false;
    }

    uint32_t conn_count = res.count_connectors;
    if (conn_count > 64u) {
        conn_count = 64u;
    }
    uint32_t conn_ids[64] = {0};
    struct drm_mode_card_res res_fill;
    memset(&res_fill, 0, sizeof(res_fill));
    res_fill.count_connectors = conn_count;
    res_fill.connector_id_ptr = (uint64_t)(uintptr_t)conn_ids;
    if (ioctl(fd, DRM_IOCTL_MODE_GETRESOURCES, &res_fill) != 0) {
        int e = errno;
        close(fd);
        if (err && err_cap) {
            snprintf(err, err_cap, "DRM_IOCTL_MODE_GETRESOURCES (connectors) failed: %s", strerror(e));
        }
        return false;
    }

    bool found_any = false;
    bool found_dsi = false;
    for (uint32_t i = 0u; i < res_fill.count_connectors && i < 64u; ++i) {
        /*
         * Probe-free drmModeGetConnectorCurrent semantics: pass count_modes=1
         * with a 1-element mode buffer on the initial ioctl so the kernel returns
         * cached modes without triggering a hardware connector reprobe.
         */
        struct drm_mode_modeinfo one_mode;
        memset(&one_mode, 0, sizeof(one_mode));
        struct drm_mode_get_connector gc;
        memset(&gc, 0, sizeof(gc));
        gc.connector_id = conn_ids[i];
        gc.count_modes = 1u;
        gc.modes_ptr = (uint64_t)(uintptr_t)&one_mode;
        if (ioctl(fd, DRM_IOCTL_MODE_GETCONNECTOR, &gc) != 0) {
            continue;
        }
        bool is_dsi = (gc.connector_type == DRM_MODE_CONNECTOR_DSI);
        if (found_dsi && !is_dsi) {
            continue;
        }
        if (found_any && !is_dsi) {
            continue;
        }

        uint32_t mode_n = gc.count_modes;
        if (mode_n > FRICO_MAX_DISPLAY_MODES) {
            mode_n = FRICO_MAX_DISPLAY_MODES;
        }
        struct drm_mode_modeinfo kmodes[FRICO_MAX_DISPLAY_MODES];
        memset(kmodes, 0, sizeof(kmodes));
        if (mode_n > 0u) {
            struct drm_mode_get_connector gc2;
            memset(&gc2, 0, sizeof(gc2));
            gc2.connector_id = conn_ids[i];
            gc2.count_modes = mode_n;
            gc2.modes_ptr = (uint64_t)(uintptr_t)kmodes;
            if (ioctl(fd, DRM_IOCTL_MODE_GETCONNECTOR, &gc2) == 0) {
                gc = gc2;
                if (gc.count_modes < mode_n) {
                    mode_n = gc.count_modes;
                }
            } else {
                mode_n = 0u;
            }
        }

        out->connector_type = gc.connector_type;
        snprintf(out->connector_name, sizeof(out->connector_name), "%s-%u",
                 is_dsi ? "DSI" : "CONN", gc.connector_type_id);
        copy_str(out->connection_status, sizeof(out->connection_status),
                 drm_conn_status_name(gc.connection));
        out->mm_width = gc.mm_width;
        out->mm_height = gc.mm_height;
        out->mode_count = 0u;

        for (uint32_t m = 0u; m < mode_n && out->mode_count < FRICO_MAX_DISPLAY_MODES; ++m) {
            FricoDisplayMode dm;
            memset(&dm, 0, sizeof(dm));
            copy_str(dm.name, sizeof(dm.name), kmodes[m].name);
            dm.hdisplay = kmodes[m].hdisplay;
            dm.vdisplay = kmodes[m].vdisplay;
            dm.clock_khz = kmodes[m].clock;
            dm.hsync_start = kmodes[m].hsync_start;
            dm.hsync_end = kmodes[m].hsync_end;
            dm.htotal = kmodes[m].htotal;
            dm.vsync_start = kmodes[m].vsync_start;
            dm.vsync_end = kmodes[m].vsync_end;
            dm.vtotal = kmodes[m].vtotal;
            dm.preferred = ((kmodes[m].type & DRM_MODE_TYPE_PREFERRED) != 0u);
            dm.has_full_timings = (dm.clock_khz > 0u && dm.htotal > 0u && dm.vtotal > 0u);
            dm.refresh_mhz = dm.has_full_timings
                                 ? frico_gfx_compute_refresh_mhz(dm.clock_khz, dm.htotal, dm.vtotal)
                                 : (kmodes[m].vrefresh * 1000u);
            out->modes[out->mode_count++] = dm;
        }

        found_any = true;
        if (is_dsi) {
            found_dsi = true;
            break;
        }
    }

    close(fd);
    if (!found_any) {
        if (err && err_cap) {
            snprintf(err, err_cap, "no readable DRM connectors found on '%s'", card_path);
        }
        return false;
    }
    out->populated = true;
    return true;
}
#else
bool frico_gfx_read_drm_card_readonly(const char *card_path, FricoDisplayModeList *out, char *err, size_t err_cap) {
    (void)card_path;
    (void)out;
    if (err && err_cap) {
        snprintf(err, err_cap, "read-only DRM UAPI ioctl is only supported on Linux");
    }
    return false;
}
#endif
