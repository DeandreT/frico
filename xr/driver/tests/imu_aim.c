// SPDX-License-Identifier: MIT
#define main tracking_main
#include "pico_observer.c"
#undef main

#define RUN "/run/user/1000/"
#define HZ 19200000LL
#define RAW ETrackingUniverseOrigin_TrackingUniverseRawAndUncalibrated

static int64_t start;
static unsigned ids[3];
static VRInputValueHandle_t sources[2];
static VRActionHandle_t aim;

static int64_t ticks(void) {
    int64_t t;
    __asm__ volatile("isb; mrs %0, cntvct_el0" : "=r"(t));
    return t;
}

// Fixed storage. Keep counter intervals and private observations off the I/O path.
struct event {
    const char *name;
    int64_t begin, end, data[8];
};
static struct event trace[1024];
static unsigned used;
static struct event *begin_event(const char *name) {
    assert(used < sizeof(trace) / sizeof(trace[0]));
    struct event *e = &trace[used++];
    e->name = name;
    e->begin = ticks();
    return e;
}

static int update_actions(void) {
    struct event *e = begin_event("update");
    int status = input->UpdateActionState(&set, sizeof(set), 1);
    e->end = ticks();
    e->data[0] = status;
    return status;
}

static void save_trace(void) {
    FILE *f = fopen("aim.trace", "wx");
    assert(f);
    fprintf(f, "%ld\n", start);
    for (unsigned i = 0; i < used; ++i) {
        struct event *e = &trace[i];
        fprintf(f, "%s %ld %ld", e->name, e->begin, e->end);
        for (int j = 0; j < 8; ++j) fprintf(f, " %ld", e->data[j]);
        fputc('\n', f);
    }
    assert(!fclose(f));
}

static bool finite_pose(const TrackedDevicePose_t *p) {
    for (int j = 0; j < 3; j++)
        for (int k = 0; k < 4; k++)
            if (!isfinite(p->mDeviceToAbsoluteTracking.m[j][k])) return false;
    return true;
}

// Read only flushed lines, retaining the last dual-hand SSC event.
static bool fresh(struct event *e) {
    static FILE *f;
    static int64_t last, right;
    if (!f) f = fopen(RUN "transport", "r");
    if (!f) {
        if (e) e->data[2] = ticks();
        return false;
    }
    clearerr(f);
    char line[16384];
    while (true) {
        long pos = ftell(f);
        if (!fgets(line, sizeof(line), f)) break;
        if (!strchr(line, '\n')) {
            assert(!fseek(f, pos, SEEK_SET));
            break;
        }
        for (char *p = strtok(line, " "); p; p = strtok(NULL, " ")) {
            int64_t t;
            int off = 0;
            if (sscanf(p, "%ld:%n", &t, &off) != 1 || !off) continue;
            char *hex = p + off;
            if (strlen(hex) >= 110 && !strncmp(hex + 24, "2a", 2) &&
                !strncmp(hex + 30, "81", 2) && !strncmp(hex + 72, "82", 2))
                right = last = t;
            else if (strlen(hex) >= 68 && !strncmp(hex + 24, "15", 2) &&
                     !strncmp(hex + 30, "82", 2))
                right = t;
        }
    }
    int64_t now = ticks();
    if (e) {
        e->data[2] = now;
        e->data[3] = last;
        e->data[4] = right;
        e->data[5] = 1;
    }
    return last >= start + 10 * HZ && now >= last && now - last <= HZ / 20 &&
           now < start + 12 * HZ;
}

// Bits: HMD, left, right, fresh transport. Lock indices at the first good sample.
static unsigned baseline(void) {
    struct event *base = begin_event("base");
    unsigned idx[] = {0,
        vr->GetTrackedDeviceIndexForControllerRole(ETrackedControllerRole_TrackedControllerRole_LeftHand),
        vr->GetTrackedDeviceIndexForControllerRole(ETrackedControllerRole_TrackedControllerRole_RightHand)};
    TrackedDevicePose_t poses[64] = {0};
    base->data[0] = ticks();
    vr->GetDeviceToAbsoluteTrackingPose(RAW, 0, poses, 64);
    base->data[1] = ticks();
    unsigned mask = fresh(base) ? 8 : 0;
    for (int i = 0; i < 3; i++) {
        unsigned n = idx[i];
        struct event *r = begin_event("raw");
        r->data[0] = n;
        r->data[1] = ids[1] ? ids[i] : -1L;
        r->data[2] = -1;
        r->end = r->begin;
        if (n < 64) {
            TrackedDevicePose_t *p = &poses[n];
            r->data[3] = p->bDeviceIsConnected;
            r->data[4] = p->bPoseIsValid;
            r->data[5] = finite_pose(p);
            r->data[6] = p->eTrackingResult;
            float y = p->vAngularVelocity.v[1];
            r->data[7] = isfinite(y) && fabsf(y) < 1000 ? (int64_t)(y * 1000000) : INT64_MIN;
        }
        if (n >= 64 || (i && (!n || idx[1] == idx[2])) || (ids[1] && n != ids[i])) continue;
        r->data[2] = vr->GetTrackedDeviceClass(n);
        r->end = ticks();
        if (r->data[2] != (i ? ETrackedDeviceClass_TrackedDeviceClass_Controller :
                                              ETrackedDeviceClass_TrackedDeviceClass_HMD)) continue;
        TrackedDevicePose_t *p = &poses[n];
        if (p->bDeviceIsConnected && p->bPoseIsValid && finite_pose(p) &&
            p->eTrackingResult == ETrackingResult_TrackingResult_Running_OK) mask |= 1u << i;
    }
    if (mask == 15 && !ids[1]) memcpy(ids, idx, sizeof(ids));
    base->data[6] = mask;
    base->end = ticks();
    return mask;
}

static void visibility(int pair, int hand, const char *step) {
    static bool seen;
    if (seen) return;
    struct event *e = begin_event("visibility");
    FILE *f = fopen(".local/share/Steam/logs/vrserver.txt", "r");
    if (!f) { e->end = ticks(); e->data[0] = -1; return; }
    char line[2048];
    while (fgets(line, sizeof(line), f))
        if (strstr(line, "VRMsg_StartVRCompositor")) {
            printf("AIM request_visible pair=%d hand=%d step=%s\n", pair, hand, step);
            seen = true;
            break;
        }
    fclose(f);
    e->end = ticks();
    e->data[0] = seen;
}

static bool quitting(void) {
    struct VREvent_t event;
    while (vr->PollNextEvent(&event, sizeof(event))) {
        if (event.eventType == EVREventType_VREvent_Quit) {
            struct event *e = begin_event("quit");
            vr->AcknowledgeQuit_Exiting();
            e->end = ticks();
            puts("AIM quit_ack=1");
            return true;
        }
    }
    return false;
}

struct totals {
    int n, before, after, api, active, connected, valid, finite, running, source, good;
};
static struct totals hands[2];

static bool measure(void) {
    FILE *f = fopen(RUN "epoch.tmp", "wx");
    assert(f);
    start = ticks();
    fprintf(f, "%ld\n", start);
    assert(!fclose(f) && !rename(RUN "epoch.tmp", RUN "start.tick"));
    int streak = 0, update = 0;
    unsigned mask = 0;
    while (ticks() - start < 108 * HZ / 10) {
        usleep(40000);
        if (quitting()) return false;
        update = update_actions();
        if (update) {
            printf("AIM setup_update=%d\n", update);
            return false;
        }
        if (ticks() - start < 10 * HZ) {
            if (ticks() - start >= 4 * HZ) (void)fresh(NULL);
            continue;
        }
        mask = baseline();
        streak = mask == 15 ? streak + 1 : 0;
        if (streak == 5) break;
    }
    printf("AIM gate streak=%d raw=%u\n", streak, mask);
    if (streak != 5 || ticks() - start >= 108 * HZ / 10) return false;
    for (int pair = 0; pair < 16; pair++) {
        if (pair) usleep(40000);
        if (quitting()) return false;
        update = update_actions();
        if (update) {
            printf("AIM pair=%d update=%d\n", pair, update);
            return false;
        }
        for (int ordinal = 0; ordinal < 2; ordinal++) {
            int i = 1 - ordinal;
            visibility(pair, i, "before");
            unsigned before = baseline();
            if (before != 15 || ticks() - start >= 12 * HZ) {
                printf("AIM stopped pair=%d hand=%d raw=%u\n", pair, i, before);
                return false;
            }
            InputPoseActionData_t p = {0};
            if (!pair) printf("AIM enter hand=%d raw=%u\n", i, before);
            struct event *call = begin_event("aim");
            if (call->begin - start >= 12 * HZ) {
                call->name = "deadline";
                call->end = call->begin;
                return false;
            }
            int e = input->GetPoseActionDataRelativeToNow(aim, RAW, 0, &p, sizeof(p), sources[i]);
            call->end = ticks();
            call->data[0] = i;
            call->data[1] = pair;
            unsigned after = baseline();
            visibility(pair, i, "after");
            InputOriginInfo_t info = {0};
            int oe = -1;
            if (!e && p.activeOrigin) {
                struct event *origin = begin_event("origin");
                oe = input->GetOriginTrackedDeviceInfo(p.activeOrigin, &info, sizeof(info));
                origin->end = ticks();
                origin->data[0] = oe;
                origin->data[1] = !oe && info.devicePath == sources[i];
                origin->data[2] = !oe && info.trackedDeviceIndex == ids[i+1];
                float y = p.pose.vAngularVelocity.v[1];
                origin->data[3] = isfinite(y) && fabsf(y) < 1000 ? (int64_t)(y * 1000000) : INT64_MIN;
            }
            bool source = !oe && info.devicePath == sources[i] && info.trackedDeviceIndex == ids[i+1];
            bool finite = !e && finite_pose(&p.pose);
            bool running = !e && p.pose.eTrackingResult == ETrackingResult_TrackingResult_Running_OK;
            bool good = before == 15 && after == 15 && !e && p.bActive && p.pose.bDeviceIsConnected &&
                        p.pose.bPoseIsValid && finite && running && source;
            call->data[2] = e;
            call->data[3] = !e && p.bActive;
            call->data[4] = !e && p.pose.bDeviceIsConnected;
            call->data[5] = !e && p.pose.bPoseIsValid;
            call->data[6] = finite;
            call->data[7] = e ? -1 : (int)p.pose.eTrackingResult;
            struct totals *t = &hands[i];
            if (!pair || (!good && t->n == t->good))
                printf("AIM sample hand=%d pair=%d before=%u after=%u err=%d active=%d "
                       "connected=%d valid=%d finite=%d tracking=%d origin_err=%d source=%d\n",
                       i, pair, before, after, e, !e && p.bActive, !e && p.pose.bDeviceIsConnected,
                       !e && p.pose.bPoseIsValid, finite, e ? -1 : (int)p.pose.eTrackingResult, oe, source);
            t->n++;
            t->before += before == 15;
            t->after += after == 15;
            t->api += !e;
            t->active += !e && p.bActive;
            t->connected += !e && p.pose.bDeviceIsConnected;
            t->valid += !e && p.pose.bPoseIsValid;
            t->finite += finite;
            t->running += running;
            t->source += source;
            t->good += good;
            if (quitting()) return false;
            if (after != 15 || ticks() - start >= 12 * HZ) return false;
        }
    }
    return hands[0].good == 16 && hands[1].good == 16;
}

int main(void) {
    setbuf(stdout, NULL);
    if (getuid() != 1000 || access("/run/pico-test", F_OK)) return 2;
    create_keys();
    flag(RUN "ready", true);
    for (int i = 0; i < 250 && access(RUN "start", F_OK); i++) usleep(100000);
    if (access(RUN "start", F_OK)) return 3;
    void *api = dlopen("/opt/steamvr/bin/linuxarm64/libopenvr_api.so", RTLD_NOW);
    if (!api) return 4;
    Init init = dlsym(api, "VR_InitInternal");
    GetInterface get = dlsym(api, "VR_GetGenericInterface");
    Shutdown stop = dlsym(api, "VR_ShutdownInternal");
    if (!init || !get || !stop) return 5;
    EVRInitError err = 0;
    if (!init(&err, EVRApplicationType_VRApplication_Background) || err) {
        printf("AIM init=%d\n", err);
        return 6;
    }
    bool ok = false;
    vr = (void *)get("FnTable:IVRSystem_023", &err);
    if (!vr || err) goto done;
    input = (void *)get("FnTable:IVRInput_010", &err);
    if (!input || err) goto done;
    int e = input->SetActionManifestPath("/run/first_use.json");
    if (!e) e = input->GetActionSetHandle("/actions/point", &set.ulActionSet);
    if (!e) e = input->GetActionHandle("/actions/point/in/aim", &aim);
    if (!e) e = input->GetInputSourceHandle("/user/hand/left", &sources[0]);
    if (!e) e = input->GetInputSourceHandle("/user/hand/right", &sources[1]);
    printf("AIM setup=%d\n", e);
    if (!e && sources[0] && sources[1] && sources[0] != sources[1]) ok = measure();
done:
    for (int i = 0; i < 2; i++) {
        struct totals t = hands[i];
        printf("AIM total hand=%d n=%d before=%d after=%d api=%d active=%d connected=%d "
               "valid=%d finite=%d running=%d source=%d good=%d\n", i, t.n, t.before,
               t.after, t.api, t.active, t.connected, t.valid, t.finite, t.running, t.source, t.good);
    }
    struct event *shutdown = begin_event("shutdown");
    stop();
    shutdown->end = ticks();
    save_trace();
    printf("AIM shutdown_returned=1 ok=%d\n", ok);
    return ok ? 0 : 8;
}
