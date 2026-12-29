// SPDX-License-Identifier: MIT
// Single-threaded extension to raw_hands.c. No driver calls or file lookup.
#include <string.h>

typedef struct VR_IVRRenderModels_FnTable Models;
typedef struct VR_IVRSystem_FnTable System;
typedef intptr_t (*GetInterface)(const char *, EVRInitError *);

enum lookup_stage { WHOLE, WHOLE_TEXTURE, BODY_NAME, BODY, BODY_TEXTURE, DONE };
struct hand_lookup {
    unsigned index;
    char name[128], body[1024];
    enum lookup_stage stage;
    RenderModel_t *model;
    int64_t deadline;
    bool failed;
};
struct lookup {
    Models *api;
    struct hand_lookup hand[2];
    bool started, stopped;
    unsigned turn;
};

static bool lookup_string(const char *s, size_t cap, uint32_t n) {
    return n > 1 && n <= cap && s[n - 1] == '\0' && strlen(s) + 1 == n;
}

static bool lookup_property(System *vr, unsigned index, ETrackedDeviceProperty key,
                            char *buf, uint32_t size, const char *expected) {
    ETrackedPropertyError error = 0;
    uint32_t n = vr->GetStringTrackedDeviceProperty(index, key, buf, size, &error);
    if (!error && lookup_string(buf, size, n) && !strcmp(buf, expected))
        return true;
    fprintf(stderr, "LOOKUP index=%u property=%d error=%d mismatch\n", index, key, error);
    return false;
}

static bool lookup_identity(System *vr, struct hand_lookup *h, unsigned side) {
    char type[128] = {0}, number[128] = {0};
    return lookup_property(vr, h->index, ETrackedDeviceProperty_Prop_ControllerType_String,
                           type, sizeof(type), "pico_controller") &&
           lookup_property(vr, h->index, ETrackedDeviceProperty_Prop_ModelNumber_String,
                           number, sizeof(number), side ? "PICO 4 right controller" : "PICO 4 left controller") &&
           lookup_property(vr, h->index, ETrackedDeviceProperty_Prop_RenderModelName_String,
                           h->name, sizeof(h->name), side ? "{monado}pico4_controller_right" :
                                                           "{monado}pico4_controller_left");
}

static void lookup_release(Models *api, struct hand_lookup *h) {
    if (h->model) {
        api->FreeRenderModel(h->model);
        h->model = NULL;
    }
}

// Keep the whole-hand and component results independent. A failure to
// load the static model must not conceal a working component path.
static void lookup_advance(Models *api, struct hand_lookup *h, bool ok, int error) {
    static const char *const labels[] = {"whole", "whole-texture", "body-name", "body", "body-texture"};
    fprintf(stderr, "LOOKUP index=%u stage=%s %s error=%d\n",
            h->index, labels[h->stage], ok ? "ok" : "failed", error);
    h->deadline = 0;
    if (!ok) h->failed = true;
    if (ok && (h->stage == WHOLE || h->stage == BODY)) {
        h->stage = h->stage == WHOLE ? WHOLE_TEXTURE : BODY_TEXTURE;
        return;
    }
    lookup_release(api, h);
    if (h->stage < BODY_NAME) h->stage = BODY_NAME;
    else if (h->stage == BODY_NAME && ok) h->stage = BODY;
    else h->stage = DONE;
}

static void lookup_poll(Models *api, struct hand_lookup *h, int64_t elapsed) {
    if (h->stage == DONE) return;
    if (h->stage == BODY_NAME) {
        uint32_t n = api->GetComponentRenderModelName(h->name, "body", h->body, sizeof(h->body));
        bool ok = lookup_string(h->body, sizeof(h->body), n) && strcmp(h->name, h->body);
        lookup_advance(api, h, ok, 0);
        return;
    }
    if (!h->deadline) h->deadline = elapsed + 1000000000L;
    if (elapsed >= h->deadline) {
        lookup_advance(api, h, false, EVRRenderModelError_VRRenderModelError_Loading);
        return;
    }
    EVRRenderModelError e;
    bool ok = false;
    if (h->stage == WHOLE || h->stage == BODY) {
        RenderModel_t *model = NULL;
        e = api->LoadRenderModel_Async(h->stage == WHOLE ? h->name : h->body, &model);
        if (!e && model) {
            h->model = model;
            ok = model->unVertexCount && model->unTriangleCount &&
                 model->rVertexData && model->rIndexData;
        }
    } else {
        RenderModel_TextureMap_t *texture = NULL;
        TextureID_t id = h->model->diffuseTextureId;
        if (id < 0) {
            lookup_advance(api, h, false, -1);
            return;
        }
        e = api->LoadTexture_Async(id, &texture);
        if (!e && texture) {
            ok = texture->unWidth && texture->unHeight && texture->rubTextureMapData;
            api->FreeTexture(texture);
        }
    }
    if (e != EVRRenderModelError_VRRenderModelError_Loading)
        lookup_advance(api, h, ok, e);
}

static void lookup_step(struct lookup *q, System *vr, GetInterface get, unsigned left,
                        unsigned right, const TrackedDevicePose_t *poses, int64_t elapsed) {
    if (q->stopped || elapsed < 4500000000L) return;
    unsigned ids[] = {left, right};
    bool ready = left != right;
    for (unsigned i = 0; i < 2; ++i) {
        unsigned id = ids[i];
        ready = ready && id > 0 && id < 64 && (!q->started || id == q->hand[i].index) &&
                vr->GetTrackedDeviceClass(id) == ETrackedDeviceClass_TrackedDeviceClass_Controller &&
                vr->GetControllerRoleForTrackedDeviceIndex(id) == i + 1 &&
                poses[id].bDeviceIsConnected && poses[id].bPoseIsValid &&
                poses[id].eTrackingResult == ETrackingResult_TrackingResult_Running_OK;
    }
    if (elapsed >= 10000000000L || (!q->started && elapsed >= 5800000000L) ||
        (q->started && !ready)) {
        fprintf(stderr, "LOOKUP role/pose/window unavailable\n");
        q->stopped = true;
        return;
    }
    if (!ready) return;
    if (!q->started) {
        q->started = true;
        fprintf(stderr, "LOOKUP left=%u right=%u\n", left, right);
        for (unsigned i = 0; i < 2; ++i) {
            q->hand[i].index = ids[i];
            if (!lookup_identity(vr, &q->hand[i], i)) q->stopped = true;
        }
        if (q->stopped) return;
        EVRInitError error = 0;
        Models *api = (void *)get("FnTable:IVRRenderModels_006", &error);
        if (error || !api || !api->LoadRenderModel_Async || !api->FreeRenderModel ||
            !api->GetComponentRenderModelName || !api->LoadTexture_Async || !api->FreeTexture) {
            fprintf(stderr, "LOOKUP interface unavailable error=%d\n", error);
            q->stopped = true;
            return;
        }
        q->api = api;
        return;
    }
    lookup_poll(q->api, &q->hand[q->turn++ % 2], elapsed);
    q->stopped = q->hand[0].stage == DONE && q->hand[1].stage == DONE;
}

static bool lookup_finish(struct lookup *q) {
    bool ok = q->api != NULL;
    for (unsigned i = 0; i < 2; ++i) {
        lookup_release(q->api, &q->hand[i]);
        ok = ok && q->hand[i].stage == DONE && !q->hand[i].failed;
    }
    fprintf(stderr, "LOOKUP client %s\n", ok ? "complete" : "unqualified");
    return ok;
}
