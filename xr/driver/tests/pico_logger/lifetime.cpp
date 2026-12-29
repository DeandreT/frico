// SPDX-License-Identifier: MIT
// Native XRT stand-ins for the pinned server methods. No driver DSO or hardware.
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>
#include "../../src/frico_openvr_lifecycle.cpp"
#include "ovrd_log.hpp"

struct Sink {
    std::vector<std::string> logs;
    int registered = 0;
};

extern "C" {
void frico_lifecycle_log(const void *state, const char *text) {
    static_cast<Sink *>(const_cast<void *>(state))->logs.emplace_back(text);
}
bool frico_lifecycle_registered(const void *state, const char *name, int kind, void *device) {
    assert(device && kind == 1 && !strcmp(name, "head"));
    ++static_cast<Sink *>(const_cast<void *>(state))->registered;
    return true;
}
void frico_lifecycle_pose(const void *, uint32_t, const LifecyclePose *) { abort(); }
void frico_lifecycle_eye_transform(const void *, uint32_t) { abort(); }
void frico_lifecycle_poll(const void *, bool) { abort(); }
void frico_lifecycle_input_requested(const void *) { abort(); }
uint64_t frico_lifecycle_container(const void *, uint32_t) { abort(); }
bool frico_lifecycle_property(const void *, uint64_t) { abort(); }
uint64_t frico_lifecycle_input_create(const void *, uint64_t) { abort(); }
bool frico_lifecycle_input_update(const void *, uint64_t) { abort(); }
}

enum Failure { None, Instance, System, Head };
static Failure failure;
using xrt_result_t = int;
constexpr int XRT_SUCCESS = 0, XRT_SYSTEM_MAX_DEVICES = 2, XRT_HAND_LEFT = 0, XRT_HAND_RIGHT = 1;
struct xrt_vec3 { float x, y, z; };
struct xrt_device { const char *str; };
struct xrt_system_roles { int left, right; };
#define XRT_SYSTEM_ROLES_INIT {0, 1}
struct Devices {
    struct { xrt_device *head; } static_roles;
    xrt_device *xdevs[2];
};
static int token;
static int xrt_instance_create(void *, int **instance) {
    if (failure == Instance) return -1;
    *instance = &token;
    return 0;
}
static int xrt_instance_create_system(int *, int **system, Devices **devices, int **space, void *) {
    if (failure == System) return -1;
    static xrt_device head{"head"}, left{"left"}, right{"right"};
    static Devices data{{}, {&left, &right}};
    data.static_roles.head = failure == Head ? nullptr : &head;
    *devices = &data;
    *system = *space = &token;
    return 0;
}
static void xrt_space_overseer_destroy(int **p) { *p = nullptr; }
static void xrt_system_devices_destroy(Devices **p) { *p = nullptr; }
static void xrt_system_destroy(int **p) { *p = nullptr; }
static void xrt_instance_destroy(int **p) {
    assert(*p == &token);
    ovrd_log("last teardown user\n");
    *p = nullptr;
}
static void xrt_system_devices_get_roles(Devices *, xrt_system_roles *) {}
static void u_builder_setup_tracking_origins(xrt_device *, void *, xrt_device *, xrt_device *,
                                             void *, xrt_vec3 *) {}

struct CDeviceDriver_Monado : vr::ITrackedDeviceServerDriver {
    CDeviceDriver_Monado(int *, xrt_device *) {}
    vr::EVRInitError Activate(uint32_t) override { abort(); }
    void Deactivate() override { abort(); }
    void EnterStandby() override { abort(); }
    void *GetComponent(const char *) override { abort(); }
    void DebugRequest(const char *, char *, uint32_t) override { abort(); }
    vr::DriverPose_t GetPose() override { abort(); }
};
struct CDeviceDriver_Monado_Controller {
    CDeviceDriver_Monado_Controller(int *, xrt_device *, int) {}
};
struct CServerDriver_Monado {
    int *m_xinst = nullptr, *m_xsys = nullptr, *m_xso = nullptr;
    Devices *m_xsysd = nullptr;
    xrt_device *m_xhmd = nullptr;
    CDeviceDriver_Monado *m_MonadoDeviceDriver = nullptr;
    CDeviceDriver_Monado_Controller *m_left = nullptr, *m_right = nullptr;
    vr::EVRInitError Init(vr::IVRDriverContext *);
    void Cleanup();
} g_serverDriverMonado;
static int g_watchdogDriverMonado;
#include "methods.inc"

static constexpr char message[] = "Unimplemented interface: IServerTrackedDeviceProvider_003\n";
static void discover(Sink &a, Sink &b, Sink *expected) {
    auto before_a = a.logs, before_b = b.logs;
    int code = 0;
    assert(!ovrd_hmd_driver_impl("IServerTrackedDeviceProvider_003", &code) && code == 105);
    if (expected) (expected == &a ? before_a : before_b).push_back(message);
    assert(a.logs == before_a && b.logs == before_b);
    code = 0;
    assert(ovrd_hmd_driver_impl(vr::IServerTrackedDeviceProvider_Version, &code) ==
           &g_serverDriverMonado && !code);
    assert(a.logs == before_a && b.logs == before_b);
}

int main() {
    assert(frico_lifecycle_abi_ok());
    Sink a, b;
    Context first(&a, false), second(&b, false), missing(&a, true);
    auto &server = g_serverDriverMonado;
    discover(a, b, nullptr);
    assert(server.Init(&missing) == vr::VRInitError_Init_InterfaceNotFound);
    discover(a, b, nullptr);
    for (Failure f : {Instance, System, Head}) {
        failure = f;
        a.logs.clear();
        assert(server.Init(&first) == vr::VRInitError_Init_HmdNotFound);
        std::vector<std::string> expected{"Initializing Monado driver\n"};
        expected.push_back(f == Instance ? "Failed to create instance\n" :
                           f == System ? "Failed to create system devices\n" :
                                         "Didn't get a HMD device!\n");
        if (f != Instance) expected.push_back("last teardown user\n");
        assert(a.logs == expected && !a.registered && b.logs.empty());
        // No Cleanup promised after a failed Init.
        discover(a, b, FIXED ? nullptr : &a);
    }
    failure = None;
    for (Sink *sink : {&a, &b}) {
        sink->logs.clear();
        auto &other = sink == &a ? b : a;
        auto previous = other.logs;
        assert(server.Init(sink == &a ? &first : &second) == vr::VRInitError_None);
        const std::vector<std::string> startup{
            "Initializing Monado driver\n", "Selected HMD head\n",
            "Added left Controller: left\n", "Added right Controller: right\n"};
        assert(sink->logs == startup && sink->registered == 1 && other.logs == previous);
        discover(a, b, sink);
        server.Cleanup();
        assert(sink->logs.size() == startup.size() + 2 && sink->logs.back() == "last teardown user\n");
        assert(other.logs == previous);
        discover(a, b, FIXED ? nullptr : sink);
    }
    puts(FIXED ? "corrected: quiet after all exits; live A and B logging preserved"
               : "baseline: retired calls reproduced after all three failures and both cleanups");
}
