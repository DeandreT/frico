// SPDX-License-Identifier: MIT
// Included only by the single-threaded raw client in the public action arm.
#include <math.h>
#include <stdlib.h>
#include "aim_deadline.h"
#include <string.h>

#define MS 1000000L
#define HZ 19200000L
#define RAW ETrackingUniverseOrigin_TrackingUniverseRawAndUncalibrated
static struct VR_IVRInput_FnTable *input;
static VRActiveActionSet_t point;
static VRActionHandle_t aim;
static VRInputValueHandle_t source[2];
static unsigned locked[2];
static FILE *trace;

// First-use boundaries only. A server log read is an observation bound:
// neither the IPC send time nor identification of the initiating call.
static void request_visible(const char *stage) {
    static long offset;
    static bool seen;
    FILE *log = fopen(".local/share/Steam/logs/vrserver.txt", "r");
    if (!log || fseek(log, offset, SEEK_SET)) {
        if (log) fclose(log);
        fprintf(stderr, "AIM IPC %s unavailable\n", stage);
        return;
    }
    char *line = NULL;
    size_t capacity = 0;
    while (getline(&line, &capacity, log) >= 0) {
        if (!strchr(line, '\n')) break;
        offset = ftell(log);
        if (strstr(line, "VRMsg_StartVRCompositor")) seen = true;
    }
    free(line);
    fclose(log);
    fprintf(stderr, "AIM IPC %s visible %d ns %ld\n", stage, seen, now());
}

static bool aim_setup(intptr_t (*get)(const char *, EVRInitError *)) {
    if (access("/run/aim_score.py", R_OK))
        return false;
    trace = fopen("aim.txt", "wx");
    if (!trace || setvbuf(trace, NULL, _IOLBF, 0))
        return false;
    mark("input-setup");
    EVRInitError error = 0;
    input = (void *)get("FnTable:IVRInput_010", &error);
    if (!input || error)
        return false;
    int e = input->SetActionManifestPath("/run/first_use.json");
    if (!e) e = input->GetActionSetHandle("/actions/point", &point.ulActionSet);
    if (!e) e = input->GetActionHandle("/actions/point/in/aim", &aim);
    if (!e) e = input->GetInputSourceHandle("/user/hand/left", &source[0]);
    if (!e) e = input->GetInputSourceHandle("/user/hand/right", &source[1]);
    fprintf(stderr, "AIM caller %d setup %d\n", getpid(), e);
    fprintf(trace, "setup %d %d %lu %lu %lu %lu\n", getpid(), e, point.ulActionSet,
            aim, source[0], source[1]);
    return !e && point.ulActionSet && aim && source[0] && source[1] && source[0] != source[1];
}

// Read complete flushed SSC lines only. This is visibility, not ingestion.
static long visible_dual(void) {
    static FILE *stream;
    static long last;
    if (!stream) stream = fopen("/run/user/1000/transport", "r");
    if (!stream) return 0;
    clearerr(stream);
    char line[16384];
    for (;;) {
        long pos = ftell(stream);
        if (!fgets(line, sizeof(line), stream)) break;
        if (!strchr(line, '\n')) {
            assert(!fseek(stream, pos, SEEK_SET));
            break;
        }
        for (char *p = strtok(line, " \n"); p; p = strtok(NULL, " \n")) {
            char *colon = strchr(p, ':');
            if (!colon) continue;
            long stamp = strtol(p, NULL, 10);
            char *hex = colon + 1;
            if (strlen(hex) == 110 && !strncmp(hex + 24, "2a", 2) &&
                !strncmp(hex + 30, "81", 2) && !strncmp(hex + 72, "82", 2))
                last = stamp;
        }
    }
    return last;
}

static bool healthy(const TrackedDevicePose_t *p) {
    if (!p->bDeviceIsConnected || !p->bPoseIsValid || p->eTrackingResult != 200)
        return false;
    for (int i = 0; i < 3; i++) {
        if (!isfinite(p->vVelocity.v[i]) || !isfinite(p->vAngularVelocity.v[i]))
            return false;
        for (int j = 0; j < 4; j++)
            if (!isfinite(p->mDeviceToAbsoluteTracking.m[i][j])) return false;
    }
    return true;
}

static bool bracket(struct VR_IVRSystem_FnTable *vr, long epoch, long floor, long limit) {
    unsigned ids[] = {0, vr->GetTrackedDeviceIndexForControllerRole(1),
                         vr->GetTrackedDeviceIndexForControllerRole(2)};
    TrackedDevicePose_t poses[64] = {0};
    long a = now();
    vr->GetDeviceToAbsoluteTrackingPose(RAW, 0, poses, 64);
    long b = now();
    long last = visible_dual(), tick;
    __asm__ volatile("isb; mrs %0, cntvct_el0" : "=r"(tick) :: "memory");
    fprintf(trace, "raw %ld %ld %ld %ld %ld", a, b, tick, last, now());
    bool ok = ids[1] && ids[2] && ids[1] != ids[2] && b - a <= 10 * MS &&
              last >= epoch + floor * HZ && tick >= last && tick - last <= HZ / 20;
    for (unsigned i = 0; i < 3; i++) {
        unsigned n = ids[i];
        if (n >= 64) {
            fprintf(trace, " missing\n");
            return false;
        }
        int cls = vr->GetTrackedDeviceClass(n);
        int role = vr->GetControllerRoleForTrackedDeviceIndex(n);
        TrackedDevicePose_t *p = &poses[n];
        fprintf(trace, " %u %d %d %d %d %d", n, cls, role, p->bDeviceIsConnected,
                p->bPoseIsValid, p->eTrackingResult);
        write_pose(trace, p);
        ok &= healthy(p) && cls == (i ? 2 : 1) &&
              (!i || (role == (int)i && (!locked[i-1] || locked[i-1] == n)));
    }
    fputc('\n', trace);
    if (ok && !locked[0]) memcpy(locked, ids + 1, sizeof(locked));
    return ok && now() < limit;
}

// An action failure stops further action attempts, never the raw timeline.
// Only a public Quit interrupts that timeline. No retry or discarded warm-up.
static bool aim_step(struct VR_IVRSystem_FnTable *vr, long start, long epoch) {
    static int phase = 2, pair, checks;
    static long next;
    if (phase > 5 || now() < next) return false;
    // Drain the growing packet log between windows, not in the first bracket.
    if (now() < start + 2L * phase * 1000 * MS) {
        (void)visible_dual();
        return false;
    }
    bool gate = phase == 5 && checks < 5;
    long floor = 2 * phase;
    long base = start + floor * 1000 * MS;
    long limit = base + (gate ? 800 : phase == 5 ? 2000 : 1800) * MS;
    if (now() < base + (gate ? 20 : phase == 5 ? 0 : 500) * MS) return false;
    if (now() >= limit) goto failed;
    if (quitting(vr)) return true;
    int ordinal = gate ? checks - 5 : pair;
    bool first = phase == 2 && !pair;
    if (first) request_visible("before-update");
    if (!pair && (!gate || !checks)) fprintf(stderr, "AIM update phase %d ordinal %d ns %ld\n", phase, ordinal, now());
    fprintf(trace, "update %d %d %ld\n", phase, ordinal, now());
    long a = now();
    if (a >= limit) goto failed;
    int e = input->UpdateActionState(&point, sizeof(point), 1);
    fprintf(trace, "updated %ld %ld %d\n", a, now(), e);
    if (first) request_visible("after-update");
    if (e || now() >= limit) goto failed;
    if (gate) {
        if (!bracket(vr, epoch, floor, limit)) goto failed;
        checks++;
    } else {
        const long deadline = a + 50 * MS;
        for (int i = 0; i < 2; i++) {
            if (!aim_remaining(now(), deadline, limit)) goto failed;
            if (quitting(vr)) return true;
            if (!aim_remaining(now(), deadline, limit)) goto failed;
            if (!bracket(vr, epoch, floor, limit)) goto failed;
            if (!aim_remaining(now(), deadline, limit)) goto failed;
            InputPoseActionData_t p = {0};
            if (!pair) fprintf(stderr, "AIM first phase %d hand %d ns %ld\n", phase, i, now());
            fprintf(trace, "request %d %lu %lu %ld\n", i, aim, source[i], now());
            a = now();
            if (!aim_remaining(a, deadline, limit)) goto failed;
            e = input->GetPoseActionDataRelativeToNow(aim, RAW, 0, &p, sizeof(p), source[i]);
            long b = now();
            fprintf(trace, "pose %ld %ld %d %d %lu %d %d %d", a, b, e, p.bActive,
                    p.activeOrigin, p.pose.bDeviceIsConnected, p.pose.bPoseIsValid,
                    p.pose.eTrackingResult);
            write_pose(trace, &p.pose);
            fputc('\n', trace);
            // Always retain the returned pose and a fresh diagnostic bracket.
            bool post = bracket(vr, epoch, floor, limit);
            bool timely = aim_remaining(now(), deadline, limit);
            if (first) request_visible(i ? "after-right-bracket" : "after-left-bracket");
            if (!pair || !timely || !post || e || !p.bActive || !healthy(&p.pose))
                fprintf(stderr, "AIM pose phase %d pair %d hand %d ns %ld %ld error %d active %d connected %d valid %d result %d post %d\n",
                        phase, pair, i, a, b, e, p.bActive, p.pose.bDeviceIsConnected,
                        p.pose.bPoseIsValid, p.pose.eTrackingResult, post);
            if (quitting(vr)) return true;
            if (!timely || !aim_remaining(now(), deadline, limit) || e || !p.activeOrigin) goto failed;
            InputOriginInfo_t info = {0};
            fprintf(trace, "lookup %lu %ld\n", p.activeOrigin, now());
            a = now();
            if (!aim_remaining(a, deadline, limit)) goto failed;
            int oe = input->GetOriginTrackedDeviceInfo(p.activeOrigin, &info, sizeof(info));
            long end = now();
            fprintf(trace, "origin %ld %ld %d %lu %u\n", a, end, oe, info.devicePath,
                    info.trackedDeviceIndex);
            if (first) request_visible(i ? "after-right-origin" : "after-left-origin");
            if (!pair || oe || info.devicePath != source[i] || info.trackedDeviceIndex != locked[i])
                fprintf(stderr, "AIM origin phase %d pair %d hand %d ns %ld %ld error %d path %d index %d\n",
                        phase, pair, i, a, end, oe, !oe && info.devicePath == source[i],
                        !oe && info.trackedDeviceIndex == locked[i]);
            if (!post || !p.bActive || !healthy(&p.pose) || oe || info.devicePath != source[i] ||
                info.trackedDeviceIndex != locked[i] || !aim_finished(end, deadline, limit)) goto failed;
        }
        if (++pair == 16) {
            phase++;
            pair = 0;
            if (phase == 6) fprintf(trace, "complete\n");
        }
    }
    next = now() + 40 * MS;
    return false;
failed:
    fprintf(stderr, "AIM stopped phase %d pair %d checks %d ns %ld\n", phase, pair, checks, now());
    fprintf(trace, "stopped\n");
    phase = 6;
    return false;
}
