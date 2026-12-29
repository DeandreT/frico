// SPDX-License-Identifier: MIT
// Host-only consumer controls. Never initialize OpenVR or register devices.
#define FRICO_LOOKUP_CONTROL
#include "raw_hands.c"
#include "render_lookup.h"

enum scenario {
    GOOD, DUPLICATE, REVERSED, WRONG_CLASS, INVALID_POSE, TYPE, NUMBER, NAME,
    PROPERTY_ERROR, NO_API, NO_FREE, WHOLE_ERROR, BAD_MESH, NO_BODY, TRUNCATED,
    BODY_ERROR, NO_ID, TEXTURE_ERROR, EMPTY_TEXTURE, MODEL_TIMEOUT, TEXTURE_TIMEOUT,
    LOST_ROLE, QUIT
};
static enum scenario test;
static unsigned acquired, released, textures, freed, attempts[4], reads[4], ack;
static RenderModel_t meshes[4];
static RenderModel_Vertex_t vertex;
static uint16_t index_data;
static uint8_t pixel;
static RenderModel_TextureMap_t image;
static const char *const names[] = {
    "{monado}pico4_controller_left", "{monado}pico4_controller_right",
    "component-l", "component-r"
};

static ETrackedDeviceClass device_class(TrackedDeviceIndex_t id) {
    assert(id == 7 || id == 3);
    return test == WRONG_CLASS ? ETrackedDeviceClass_TrackedDeviceClass_HMD :
                                 ETrackedDeviceClass_TrackedDeviceClass_Controller;
}

static ETrackedControllerRole role(TrackedDeviceIndex_t id) {
    return (id == 7) != (test == REVERSED) ? ETrackedControllerRole_TrackedControllerRole_LeftHand :
                                             ETrackedControllerRole_TrackedControllerRole_RightHand;
}

static uint32_t property(TrackedDeviceIndex_t id, ETrackedDeviceProperty key,
                         char *out, uint32_t size, ETrackedPropertyError *error) {
    bool right = id == 3;
    const char *s;
    if (key == ETrackedDeviceProperty_Prop_ControllerType_String)
        s = test == TYPE ? "wrong" : "pico_controller";
    else if (key == ETrackedDeviceProperty_Prop_ModelNumber_String)
        s = test == NUMBER ? "wrong" : right ? "PICO 4 right controller" : "PICO 4 left controller";
    else {
        assert(key == ETrackedDeviceProperty_Prop_RenderModelName_String);
        s = names[right ^ (test == NAME)];
        if (test == PROPERTY_ERROR) *error = ETrackedPropertyError_TrackedProp_UnknownProperty;
    }
    return snprintf(out, size, "%s", s) + 1;
}

static uint32_t component(char *name, char *part, char *out, uint32_t size) {
    assert(!strcmp(part, "body"));
    if (test == NO_BODY) return 0;
    if (test == TRUNCATED) return size + 1;
    return snprintf(out, size, "%s", names[2 + !strcmp(name, names[1])]) + 1;
}

static EVRRenderModelError load(char *key, RenderModel_t **out) {
    unsigned i = 0;
    while (i < 4 && strcmp(key, names[i])) ++i;
    assert(i < 4);
    if (!attempts[i]++ || test == MODEL_TIMEOUT)
        return EVRRenderModelError_VRRenderModelError_Loading;
    if ((test == WHOLE_ERROR && !i) || (test == BODY_ERROR && i == 3))
        return EVRRenderModelError_VRRenderModelError_InvalidModel;
    ++acquired;
    meshes[i] = (RenderModel_t){&vertex, 3, &index_data, test != BAD_MESH,
                                test == NO_ID ? -1 : (int)i};
    *out = &meshes[i];
    return 0;
}

static void release(RenderModel_t *model) {
    assert(model && model->rVertexData);
    model->rVertexData = NULL;
    ++released;
}

static EVRRenderModelError texture(TextureID_t id, RenderModel_TextureMap_t **out) {
    assert(id >= 0 && id < 4 && meshes[id].rVertexData);
    if (!reads[id]++ || test == TEXTURE_TIMEOUT)
        return EVRRenderModelError_VRRenderModelError_Loading;
    if (test == TEXTURE_ERROR && id == 2)
        return EVRRenderModelError_VRRenderModelError_InvalidTexture;
    ++textures;
    image = (RenderModel_TextureMap_t){.unWidth = 1, .unHeight = test != EMPTY_TEXTURE,
                                       .rubTextureMapData = &pixel};
    *out = &image;
    return 0;
}

static void release_texture(RenderModel_TextureMap_t *map) {
    assert(map == &image && map->rubTextureMapData);
    map->rubTextureMapData = NULL;
    ++freed;
}

static intptr_t get(const char *key, EVRInitError *error) {
    assert(!strcmp(key, "FnTable:IVRRenderModels_006") && !*error);
    static Models api = {.LoadRenderModel_Async = load, .FreeRenderModel = release,
                         .LoadTexture_Async = texture, .GetComponentRenderModelName = component};
    api.FreeTexture = test == NO_FREE ? NULL : release_texture;
    return test == NO_API ? 0 : (intptr_t)&api;
}

static bool poll(struct VREvent_t *event, uint32_t size) {
    assert(size == sizeof(*event));
    event->eventType = EVREventType_VREvent_Quit;
    return test == QUIT && acquired && !ack;
}

static void acknowledge(void) { ++ack; }

int main(void) {
    System vr = {.GetTrackedDeviceClass = device_class, .GetControllerRoleForTrackedDeviceIndex = role,
                 .GetStringTrackedDeviceProperty = property, .PollNextEvent = poll,
                 .AcknowledgeQuit_Exiting = acknowledge};
    assert(!strcmp(IVRRenderModels_Version, "IVRRenderModels_006"));
    for (test = GOOD; test <= QUIT; ++test) {
        struct lookup q = {0};
        TrackedDevicePose_t poses[64] = {0};
        poses[7] = poses[3] = (TrackedDevicePose_t){
            .bDeviceIsConnected = true, .bPoseIsValid = test != INVALID_POSE,
            .eTrackingResult = ETrackingResult_TrackingResult_Running_OK};
        acquired = released = textures = freed = ack = 0;
        memset(attempts, 0, sizeof(attempts));
        memset(reads, 0, sizeof(reads));
        int64_t t = 4490000000L;
        while (!q.stopped && t < 10000000000L && !quitting(&vr)) {
            unsigned left = test == DUPLICATE || (test == LOST_ROLE && acquired) ? 3 : 7;
            lookup_step(&q, &vr, get, left, 3, poses, t);
            t += 10000000L;
        }
        assert(lookup_finish(&q) == (test == GOOD));
        assert(acquired == released && textures == freed);
        if (test == GOOD) assert(acquired == 4 && textures == 4);
        if (test <= NO_FREE && test != GOOD) assert(!attempts[0] && !attempts[1]);
        if (test == WHOLE_ERROR) assert(reads[2] && reads[3] && !reads[0]);
        if (test == NO_BODY || test == TRUNCATED) assert(!attempts[2] && !attempts[3]);
        if (test == BODY_ERROR) assert(textures == 3 && !reads[3]);
        if (test == NO_ID || test == BAD_MESH) assert(!reads[0] && !reads[2]);
        if (test == TEXTURE_ERROR) assert(acquired == 4 && textures == 3);
        if (test == MODEL_TIMEOUT || test == TEXTURE_TIMEOUT)
            assert(t >= 6500000000L && t < 7000000000L);
        if (test == QUIT || test == LOST_ROLE) assert(acquired == 1 && !textures);
        assert(ack == (test == QUIT));
    }
    puts("Generated render lookup consumer controls passed");
}
