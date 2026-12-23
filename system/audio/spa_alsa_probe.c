/* SPDX-License-Identifier: MIT
 *
 * Minimal ARM64 runtime diagnostic for Frico's PICO 4 audio stack ABI check.
 *
 * Runs strictly inside an isolated network-free bwrap --unshare-all private root
 * under qemu-aarch64 with zero /dev/snd or /dev/video* devices:
 *   1. Loads libpipewire-0.3.so.0 (RTLD_NOW) and enforces exact pw_get_library_version().
 *   2. Loads overpressure-spa-alsa libspa-alsa.so (RTLD_NOW) and enumerates all SPA factories.
 *   3. Instantiates api.alsa.pcm.sink and api.alsa.pcm.source on the ALSA software "null"
 *      PCM using libspa-support.so and PICO 4's period/headroom/disable-batch properties.
 *   4. Writes a 1024-frame S32_LE/48kHz/2ch zeroed silence buffer to ALSA "null" via libasound.
 *   5. Parses shipped PICO 4 ALSA UCM2 files through libasound's authentic snd_config_load().
 */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Minimal PipeWire SPA plugin ABI v1 definitions (zero external header dependencies). */
struct spa_dict_item {
    const char *key;
    const char *value;
};

struct spa_dict {
    uint32_t flags;
    uint32_t n_items;
    const struct spa_dict_item *items;
};

struct spa_support {
    const char *type;
    void *data;
};

struct spa_interface_info {
    const char *type;
};

struct spa_handle {
    uint32_t version;
    int (*get_interface)(struct spa_handle *handle, const char *type, void **iface);
    int (*clear)(struct spa_handle *handle);
};

struct spa_handle_factory {
    uint32_t version;
    const char *name;
    const struct spa_dict *info;
    size_t (*get_size)(const struct spa_handle_factory *factory, const struct spa_dict *params);
    int (*init)(const struct spa_handle_factory *factory,
                struct spa_handle *handle,
                const struct spa_dict *info,
                const struct spa_support *support,
                uint32_t n_support);
    int (*enum_interface_info)(const struct spa_handle_factory *factory,
                               const struct spa_interface_info **info,
                               uint32_t *index);
};

typedef int (*spa_enum_fn)(const struct spa_handle_factory **factory, uint32_t *index);
typedef const char *(*pw_ver_fn)(void);
typedef void (*pw_init_fn)(int *argc, char **argv[]);
typedef void (*pw_deinit_fn)(void);
typedef void *(*pw_main_loop_new_fn)(const struct spa_dict *props);
typedef void *(*pw_main_loop_get_loop_fn)(void *loop);
typedef void (*pw_main_loop_destroy_fn)(void *loop);
typedef void *(*pw_properties_new_fn)(const char *key, ...);
typedef void *(*pw_context_new_fn)(void *main_loop, void *props, size_t user_data_size);
typedef void (*pw_context_destroy_fn)(void *context);
typedef const char *(*pw_context_find_spa_lib_fn)(void *context, const char *factory_name);
typedef struct spa_handle *(*pw_context_load_spa_handle_fn)(
    void *context, const char *factory_name, const struct spa_dict *info);
typedef int (*pw_unload_spa_handle_fn)(struct spa_handle *handle);
typedef int (*snd_pcm_open_fn)(void **pcmp, const char *name, int stream, int mode);
typedef int (*snd_pcm_set_params_fn)(void *pcm, int format, int access, unsigned int channels,
                                     unsigned int rate, int soft_resample, unsigned int latency);
typedef long (*snd_pcm_writei_fn)(void *pcm, const void *buffer, unsigned long size);
typedef int (*snd_pcm_close_fn)(void *pcm);
typedef const char *(*snd_strerror_fn)(int errnum);
typedef int (*snd_input_stdio_open_fn)(void **inputp, const char *file, const char *mode);
typedef int (*snd_input_close_fn)(void *input);
typedef int (*snd_config_top_fn)(void **config);
typedef int (*snd_config_load_fn)(void *config, void *in);
typedef int (*snd_config_delete_fn)(void *config);

enum {
    FRICO_SND_PCM_STREAM_PLAYBACK = 0,
    FRICO_SND_PCM_ACCESS_RW_INTERLEAVED = 3,
    FRICO_SND_PCM_FORMAT_S32_LE = 10,
    FRICO_SILENCE_FRAMES = 1024,
    FRICO_CHANNELS = 2,
    FRICO_SAMPLE_RATE_HZ = 48000,
    FRICO_LATENCY_US = 21333,
};

static const struct spa_handle_factory *find_factory(spa_enum_fn enum_fn, const char *want_name) {
    uint32_t idx = 0;
    const struct spa_handle_factory *f = NULL;
    while (enum_fn(&f, &idx) == 1) {
        if (f && f->name && strcmp(f->name, want_name) == 0) {
            return f;
        }
    }
    return NULL;
}

static struct spa_handle *create_handle(const struct spa_handle_factory *f,
                                        const struct spa_dict *info,
                                        const struct spa_support *support,
                                        uint32_t n_support,
                                        int *out_rc) {
    size_t sz = f->get_size(f, info);
    struct spa_handle *h = calloc(1, sz > sizeof(*h) ? sz : sizeof(*h));
    if (!h) {
        *out_rc = -12;
        return NULL;
    }
    *out_rc = f->init(f, h, info, support, n_support);
    if (*out_rc < 0) {
        free(h);
        return NULL;
    }
    return h;
}

static int probe_spa_null_endpoint(const struct spa_handle_factory *factory,
                                   const char *label,
                                   const struct spa_support *support,
                                   uint32_t n_support) {
    struct spa_dict_item items[4] = {
        {"api.alsa.path", "null"},
        {"api.alsa.period-size", "1024"},
        {"api.alsa.headroom", "2048"},
        {"api.alsa.disable-batch", "true"},
    };
    struct spa_dict info = {0, 4, items};
    int rc = 0;
    struct spa_handle *h = create_handle(factory, &info, support, n_support, &rc);
    if (!h) {
        fprintf(stderr, "init %s on ALSA null failed: %d\n", label, rc);
        return -1;
    }
    void *iface = NULL;
    int gi_rc = h->get_interface(h, "Spa:Pointer:Interface:Node", &iface);
    int ok = (gi_rc == 0 && iface != NULL);
    h->clear(h);
    free(h);
    if (!ok) {
        fprintf(stderr, "get_interface(Node) failed for %s: %d\n", label, gi_rc);
        return -1;
    }
    printf("spa_null_%s_init=ok\n", label);
    return 0;
}

static int probe_context_factory(void *ctx,
                                 pw_context_find_spa_lib_fn p_find,
                                 pw_context_load_spa_handle_fn p_load,
                                 pw_unload_spa_handle_fn p_unload,
                                 const char *key,
                                 const char *factory_name,
                                 const char *iface_type,
                                 const struct spa_dict *info) {
    const char *lib_name = p_find ? p_find(ctx, factory_name) : NULL;
    struct spa_handle *h = p_load(ctx, factory_name, info);
    if (!h) {
        fprintf(stderr, "pw_context_load_spa_handle(%s) failed (lib=%s)\n",
                factory_name, lib_name ? lib_name : "(null)");
        return -1;
    }
    void *iface = NULL;
    int gi_rc = h->get_interface(h, iface_type, &iface);
    Dl_info di;
    memset(&di, 0, sizeof(di));
    int addr_ok = dladdr((void *)h->get_interface, &di);
    char resolved[PATH_MAX];
    const char *rp = (addr_ok && di.dli_fname && realpath(di.dli_fname, resolved))
                         ? resolved
                         : ((addr_ok && di.dli_fname) ? di.dli_fname : "");
    int rc = 0;
    if (gi_rc != 0 || !iface || !rp[0]) {
        fprintf(stderr, "get_interface/dladdr failed for %s (gi=%d, path=%s)\n",
                factory_name, gi_rc, rp);
        rc = -1;
    } else {
        printf("ctx_find_%s=%s\n", key, lib_name ? lib_name : "");
        printf("ctx_load_%s=%s\n", key, rp);
    }
    p_unload(h);
    return rc;
}

static int run_context_resolve_mode(void *pw_lib, const char *conf_name) {
    pw_init_fn p_init = (pw_init_fn)dlsym(pw_lib, "pw_init");
    pw_deinit_fn p_deinit = (pw_deinit_fn)dlsym(pw_lib, "pw_deinit");
    pw_main_loop_new_fn p_loop_new = (pw_main_loop_new_fn)dlsym(pw_lib, "pw_main_loop_new");
    pw_main_loop_get_loop_fn p_loop_get = (pw_main_loop_get_loop_fn)dlsym(pw_lib, "pw_main_loop_get_loop");
    pw_main_loop_destroy_fn p_loop_destroy = (pw_main_loop_destroy_fn)dlsym(pw_lib, "pw_main_loop_destroy");
    pw_properties_new_fn p_props_new = (pw_properties_new_fn)dlsym(pw_lib, "pw_properties_new");
    pw_context_new_fn p_ctx_new = (pw_context_new_fn)dlsym(pw_lib, "pw_context_new");
    pw_context_destroy_fn p_ctx_destroy = (pw_context_destroy_fn)dlsym(pw_lib, "pw_context_destroy");
    pw_context_find_spa_lib_fn p_find = (pw_context_find_spa_lib_fn)dlsym(pw_lib, "pw_context_find_spa_lib");
    pw_context_load_spa_handle_fn p_load = (pw_context_load_spa_handle_fn)dlsym(pw_lib, "pw_context_load_spa_handle");
    pw_unload_spa_handle_fn p_unload = (pw_unload_spa_handle_fn)dlsym(pw_lib, "pw_unload_spa_handle");
    if (!p_init || !p_deinit || !p_loop_new || !p_loop_get || !p_loop_destroy ||
        !p_props_new || !p_ctx_new || !p_ctx_destroy || !p_find || !p_load || !p_unload) {
        fprintf(stderr, "missing required libpipewire context symbols\n");
        return 40;
    }

    int ac = 0;
    char **av = NULL;
    p_init(&ac, &av);
    void *ml = p_loop_new(NULL);
    if (!ml) {
        fprintf(stderr, "pw_main_loop_new failed\n");
        p_deinit();
        return 41;
    }
    void *props = p_props_new("config.name", conf_name, NULL);
    void *ctx = p_ctx_new(p_loop_get(ml), props, 0);
    if (!ctx) {
        fprintf(stderr, "pw_context_new(%s) failed\n", conf_name);
        p_loop_destroy(ml);
        p_deinit();
        return 42;
    }

    struct spa_dict_item alsa_items[4] = {
        {"api.alsa.path", "null"},
        {"api.alsa.period-size", "1024"},
        {"api.alsa.headroom", "2048"},
        {"api.alsa.disable-batch", "true"},
    };
    struct spa_dict alsa_info = {0, 4, alsa_items};

    int rc = 0;
    if (probe_context_factory(ctx, p_find, p_load, p_unload,
                              "api_alsa_pcm_sink", "api.alsa.pcm.sink",
                              "Spa:Pointer:Interface:Node", &alsa_info) != 0) {
        rc = 43;
    } else if (probe_context_factory(ctx, p_find, p_load, p_unload,
                                     "api_alsa_pcm_source", "api.alsa.pcm.source",
                                     "Spa:Pointer:Interface:Node", &alsa_info) != 0) {
        rc = 44;
    } else if (probe_context_factory(ctx, p_find, p_load, p_unload,
                                     "support_cpu", "support.cpu",
                                     "Spa:Pointer:Interface:CPU", NULL) != 0) {
        rc = 45;
    } else if (probe_context_factory(ctx, p_find, p_load, p_unload,
                                     "audio_convert", "audio.convert",
                                     "Spa:Pointer:Interface:Node", NULL) != 0) {
        rc = 46;
    }

    p_ctx_destroy(ctx);
    p_loop_destroy(ml);
    p_deinit();
    return rc;
}

int main(int argc, char **argv) {
    int context_mode = 0;
    const char *expected_pw = "1.6.8";
    const char *spa_alsa_path = "/usr/lib/overpressure-spa-alsa/libspa-alsa.so";
    const char *conf_name = "wireplumber.conf";
    const char *spa_support_path = "/usr/lib/spa-0.2/support/libspa-support.so";

    if (argc > 1 && strcmp(argv[1], "--context-resolve") == 0) {
        context_mode = 1;
        if (argc > 2) {
            expected_pw = argv[2];
        }
        if (argc > 3) {
            conf_name = argv[3];
        }
    } else {
        if (argc > 1) {
            expected_pw = argv[1];
        }
        if (argc > 2) {
            spa_alsa_path = argv[2];
        }
    }

    /* 1. Enforce exact PipeWire runtime library version before loading ABI-locked plugin */
    void *pw_lib = dlopen("libpipewire-0.3.so.0", RTLD_NOW | RTLD_LOCAL);
    if (!pw_lib) {
        fprintf(stderr, "dlopen libpipewire-0.3.so.0 failed: %s\n", dlerror());
        return 10;
    }
    pw_ver_fn pw_get_library_version = (pw_ver_fn)dlsym(pw_lib, "pw_get_library_version");
    if (!pw_get_library_version) {
        fprintf(stderr, "dlsym pw_get_library_version failed\n");
        return 11;
    }
    const char *pw_ver = pw_get_library_version();
    printf("pipewire_library_version=%s\n", pw_ver ? pw_ver : "");
    if (!pw_ver || strcmp(pw_ver, expected_pw) != 0) {
        fprintf(stderr, "VERSION_MISMATCH: expected %s, got %s\n", expected_pw, pw_ver ? pw_ver : "(null)");
        return 20;
    }

    if (context_mode) {
        return run_context_resolve_mode(pw_lib, conf_name);
    }

    /* 2. Load overpressure-spa-alsa libspa-alsa.so strictly with RTLD_NOW and enumerate factories */
    void *alsa_spa = dlopen(spa_alsa_path, RTLD_NOW | RTLD_LOCAL);
    if (!alsa_spa) {
        fprintf(stderr, "dlopen %s failed: %s\n", spa_alsa_path, dlerror());
        return 12;
    }
    spa_enum_fn alsa_enum = (spa_enum_fn)dlsym(alsa_spa, "spa_handle_factory_enum");
    if (!alsa_enum) {
        fprintf(stderr, "dlsym spa_handle_factory_enum failed\n");
        return 13;
    }
    uint32_t idx = 0, count = 0;
    const struct spa_handle_factory *f = NULL;
    printf("spa_alsa_factories=");
    while (alsa_enum(&f, &idx) == 1) {
        if (!f || !f->name) {
            fprintf(stderr, "malformed spa_handle_factory at index %u\n", idx);
            return 14;
        }
        if (count > 0) {
            printf(",");
        }
        printf("%s", f->name);
        count++;
    }
    printf("\nspa_alsa_factory_count=%u\n", count);

    /* 3. Instantiate api.alsa.pcm.sink and api.alsa.pcm.source on ALSA software "null" */
    void *sup_lib = dlopen(spa_support_path, RTLD_NOW | RTLD_LOCAL);
    if (!sup_lib) {
        fprintf(stderr, "dlopen %s failed: %s\n", spa_support_path, dlerror());
        return 15;
    }
    spa_enum_fn sup_enum = (spa_enum_fn)dlsym(sup_lib, "spa_handle_factory_enum");
    if (!sup_enum) {
        fprintf(stderr, "dlsym support spa_handle_factory_enum failed\n");
        return 15;
    }
    const struct spa_handle_factory *f_sys = find_factory(sup_enum, "support.system");
    const struct spa_handle_factory *f_loop = find_factory(sup_enum, "support.loop");
    const struct spa_handle_factory *f_sink = find_factory(alsa_enum, "api.alsa.pcm.sink");
    const struct spa_handle_factory *f_source = find_factory(alsa_enum, "api.alsa.pcm.source");
    if (!f_sys || !f_loop || !f_sink || !f_source) {
        fprintf(stderr, "missing required SPA factory\n");
        return 16;
    }

    int rc = 0;
    struct spa_handle *h_sys = create_handle(f_sys, NULL, NULL, 0, &rc);
    if (!h_sys) {
        fprintf(stderr, "init support.system failed: %d\n", rc);
        return 17;
    }
    void *if_sys = NULL;
    h_sys->get_interface(h_sys, "Spa:Pointer:Interface:System", &if_sys);

    struct spa_support loop_sup[2] = {
        {"Spa:Pointer:Interface:System", if_sys},
        {"Spa:Pointer:Interface:DataSystem", if_sys},
    };
    struct spa_handle *h_loop = create_handle(f_loop, NULL, loop_sup, 2, &rc);
    if (!h_loop) {
        fprintf(stderr, "init support.loop failed: %d\n", rc);
        h_sys->clear(h_sys);
        free(h_sys);
        return 18;
    }
    void *if_loop = NULL, *if_loop_ctrl = NULL, *if_loop_utils = NULL;
    h_loop->get_interface(h_loop, "Spa:Pointer:Interface:Loop", &if_loop);
    h_loop->get_interface(h_loop, "Spa:Pointer:Interface:LoopControl", &if_loop_ctrl);
    h_loop->get_interface(h_loop, "Spa:Pointer:Interface:LoopUtils", &if_loop_utils);

    struct spa_support alsa_sup[6] = {
        {"Spa:Pointer:Interface:System", if_sys},
        {"Spa:Pointer:Interface:DataSystem", if_sys},
        {"Spa:Pointer:Interface:Loop", if_loop},
        {"Spa:Pointer:Interface:DataLoop", if_loop},
        {"Spa:Pointer:Interface:LoopControl", if_loop_ctrl},
        {"Spa:Pointer:Interface:LoopUtils", if_loop_utils},
    };

    if (probe_spa_null_endpoint(f_sink, "sink", alsa_sup, 6) != 0) {
        return 19;
    }
    if (probe_spa_null_endpoint(f_source, "source", alsa_sup, 6) != 0) {
        return 21;
    }

    h_loop->clear(h_loop);
    free(h_loop);
    h_sys->clear(h_sys);
    free(h_sys);

    /* 4. Exercise libasound.so.2 on ALSA "null" PCM with a 1024-frame zeroed silence buffer */
    void *asound = dlopen("libasound.so.2", RTLD_NOW | RTLD_LOCAL);
    if (!asound) {
        fprintf(stderr, "dlopen libasound.so.2 failed: %s\n", dlerror());
        return 30;
    }
    snd_pcm_open_fn p_open = (snd_pcm_open_fn)dlsym(asound, "snd_pcm_open");
    snd_pcm_set_params_fn p_set = (snd_pcm_set_params_fn)dlsym(asound, "snd_pcm_set_params");
    snd_pcm_writei_fn p_writei = (snd_pcm_writei_fn)dlsym(asound, "snd_pcm_writei");
    snd_pcm_close_fn p_close = (snd_pcm_close_fn)dlsym(asound, "snd_pcm_close");
    snd_strerror_fn p_err = (snd_strerror_fn)dlsym(asound, "snd_strerror");
    if (!p_open || !p_set || !p_writei || !p_close || !p_err) {
        fprintf(stderr, "missing libasound PCM symbols\n");
        return 30;
    }

    void *pcm = NULL;
    rc = p_open(&pcm, "null", FRICO_SND_PCM_STREAM_PLAYBACK, 0);
    if (rc < 0) {
        fprintf(stderr, "snd_pcm_open(null) failed: %s\n", p_err(rc));
        return 31;
    }
    rc = p_set(pcm,
               FRICO_SND_PCM_FORMAT_S32_LE,
               FRICO_SND_PCM_ACCESS_RW_INTERLEAVED,
               FRICO_CHANNELS,
               FRICO_SAMPLE_RATE_HZ,
               1,
               FRICO_LATENCY_US);
    if (rc < 0) {
        fprintf(stderr, "snd_pcm_set_params(S32_LE/48kHz/2ch) failed: %s\n", p_err(rc));
        p_close(pcm);
        return 32;
    }
    int32_t silence[FRICO_SILENCE_FRAMES * FRICO_CHANNELS];
    memset(silence, 0, sizeof(silence));
    long written = p_writei(pcm, silence, FRICO_SILENCE_FRAMES);
    p_close(pcm);
    if (written != FRICO_SILENCE_FRAMES) {
        fprintf(stderr, "snd_pcm_writei expected %d, got %ld\n", FRICO_SILENCE_FRAMES, written);
        return 33;
    }
    printf("alsa_null_silence_frames=%ld\n", written);

    /* 5. Parse shipped PICO 4 ALSA UCM2 configs through authentic libasound snd_config_load */
    snd_input_stdio_open_fn c_in_open = (snd_input_stdio_open_fn)dlsym(asound, "snd_input_stdio_open");
    snd_input_close_fn c_in_close = (snd_input_close_fn)dlsym(asound, "snd_input_close");
    snd_config_top_fn c_top = (snd_config_top_fn)dlsym(asound, "snd_config_top");
    snd_config_load_fn c_load = (snd_config_load_fn)dlsym(asound, "snd_config_load");
    snd_config_delete_fn c_del = (snd_config_delete_fn)dlsym(asound, "snd_config_delete");
    if (!c_in_open || !c_in_close || !c_top || !c_load || !c_del) {
        fprintf(stderr, "missing libasound config parser symbols\n");
        return 34;
    }
    const char *ucm_files[2] = {
        "/usr/share/alsa/ucm2/conf.d/sm8250/PICO4.conf",
        "/usr/share/alsa/ucm2/conf.d/sm8250/PICO4-HiFi.conf",
    };
    for (int i = 0; i < 2; i++) {
        void *in = NULL;
        void *cfg = NULL;
        rc = c_in_open(&in, ucm_files[i], "r");
        if (rc < 0) {
            fprintf(stderr, "open %s failed: %s\n", ucm_files[i], p_err(rc));
            return 35;
        }
        c_top(&cfg);
        rc = c_load(cfg, in);
        c_in_close(in);
        c_del(cfg);
        if (rc < 0) {
            fprintf(stderr, "snd_config_load(%s) failed: %s\n", ucm_files[i], p_err(rc));
            return 36;
        }
    }
    printf("alsa_ucm2_pico4_parsed=ok\n");
    return 0;
}
