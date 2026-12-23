// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//
// Minimal isolated ARM64 / native ABI load smoke probe for Frico.
//
// Default mode (OpenVR driver):
//   - dlopen(driver_so_path, RTLD_NOW | RTLD_LOCAL)
//   - dlsym("HmdDriverFactory") via the open ValveSoftware/openvr openvr_driver.h ABI
//   - Queries IServerTrackedDeviceProvider_004 and (unless --no-watchdog)
//     IVRWatchdogProvider_001, verifies rejection of an unsupported interface
//     (VRInitError_Init_InterfaceNotFound = 105), reads read-only
//     IServerTrackedDeviceProvider::GetInterfaceVersions(), enumerates loaded
//     shared objects via dl_iterate_phdr(), records isolation facts, and dlclose().
//   - NEVER calls Init(), Cleanup(), RunFrame(), activates services, or accesses hardware.
//
// --vit mode (Basalt VIT shared library):
//   - dlopen(libbasalt_path, RTLD_NOW | RTLD_LOCAL)
//   - dlsym("vit_api_get_version") and calls ONLY vit_api_get_version(&maj, &min, &pat)
//   - Checks presence of core VIT symbols via dlsym() ONLY (NEVER calls tracker/camera APIs)
//   - Enumerates loaded shared objects, records isolation facts, and dlclose().

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <openvr/openvr_driver.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <dlfcn.h>
#include <link.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>

namespace {

using HmdDriverFactoryFn = void *(*)(const char *, int *);
using VitApiGetVersionFn = int (*)(uint32_t *, uint32_t *, uint32_t *);

constexpr const char *kUnsupportedInterface = "IVRDriver_FricoUnsupported_999";

constexpr const char *kVitExpectedExports[] = {
    "vit_api_get_version",
    "vit_tracker_create",
    "vit_tracker_destroy",
    "vit_tracker_start",
    "vit_tracker_stop",
    "vit_tracker_get_supported_extensions",
    "vit_tracker_push_imu_sample",
    "vit_tracker_push_img_sample",
    "vit_tracker_pop_pose",
};

void json_escape(const char *s) {
    std::putchar('"');
    if (s != nullptr) {
        for (; *s != '\0'; ++s) {
            const unsigned char c = static_cast<unsigned char>(*s);
            if (c == '"' || c == '\\') {
                std::putchar('\\');
                std::putchar(static_cast<int>(c));
            } else if (c == '\n') {
                std::fputs("\\n", stdout);
            } else if (c == '\r') {
                std::fputs("\\r", stdout);
            } else if (c == '\t') {
                std::fputs("\\t", stdout);
            } else if (c < 0x20) {
                std::printf("\\u%04x", static_cast<unsigned int>(c));
            } else {
                std::putchar(static_cast<int>(c));
            }
        }
    }
    std::putchar('"');
}

struct PhdrCollector {
    int count = 0;
    const char *names[256] = {};
};

int collect_phdr(struct dl_phdr_info *info, size_t /*size*/, void *data) {
    auto *collector = static_cast<PhdrCollector *>(data);
    if (info != nullptr && info->dlpi_name != nullptr && info->dlpi_name[0] != '\0' &&
        collector->count < 256) {
        collector->names[collector->count++] = info->dlpi_name;
    }
    return 0;
}

bool path_exists(const char *path) {
    struct stat st {};
    return lstat(path, &st) == 0;
}

int count_dir_entries(const char *path) {
    DIR *dir = opendir(path);
    if (dir == nullptr) {
        return -1;
    }
    int count = 0;
    while (struct dirent *ent = readdir(dir)) {
        if (std::strcmp(ent->d_name, ".") == 0 || std::strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        ++count;
    }
    closedir(dir);
    return count;
}

struct IsolationFacts {
    int home_entries = -1;
    bool has_dev_dri = false;
    bool has_dev_usb = false;
    bool has_host_mnt = false;
    int mnt_entries = -1;
};

IsolationFacts gather_isolation() {
    IsolationFacts iso {};
    const char *home_env = std::getenv("HOME");
    iso.home_entries =
        (home_env != nullptr && home_env[0] != '\0') ? count_dir_entries(home_env) : -1;
    iso.has_dev_dri = path_exists("/dev/dri");
    iso.has_dev_usb = path_exists("/dev/bus/usb");
    iso.has_host_mnt = path_exists("/mnt");
    iso.mnt_entries = iso.has_host_mnt ? count_dir_entries("/mnt") : -1;
    return iso;
}

void print_isolation_json(const IsolationFacts &iso) {
    std::printf(
        "\"isolation\":{\"home_entry_count\":%d,\"has_dev_dri\":%s,\"has_dev_usb\":%s,"
        "\"has_host_mnt\":%s,\"mnt_entry_count\":%d}",
        iso.home_entries,
        iso.has_dev_dri ? "true" : "false",
        iso.has_dev_usb ? "true" : "false",
        iso.has_host_mnt ? "true" : "false",
        iso.mnt_entries);
}

int run_vit_mode(const char *lib_path, const char *machine, long page_size, const IsolationFacts &iso) {
    dlerror();
    void *handle = dlopen(lib_path, RTLD_NOW | RTLD_LOCAL);
    if (handle == nullptr) {
        const char *err = dlerror();
        std::printf("{\"ok\":false,\"mode\":\"vit\",\"stage\":\"dlopen\",\"machine\":");
        json_escape(machine);
        std::printf(",\"page_size\":%ld,\"library_path\":", page_size);
        json_escape(lib_path);
        std::printf(",\"dlopen_flags\":\"RTLD_NOW|RTLD_LOCAL\",\"tracking_api_called\":false,\"error\":");
        json_escape(err != nullptr ? err : "unknown dlopen failure");
        std::printf("}\n");
        std::fflush(stdout);
        return 1;
    }

    dlerror();
    void *ver_sym = dlsym(handle, "vit_api_get_version");
    const char *ver_err = dlerror();
    if (ver_sym == nullptr || ver_err != nullptr) {
        std::printf("{\"ok\":false,\"mode\":\"vit\",\"stage\":\"dlsym\",\"machine\":");
        json_escape(machine);
        std::printf(",\"page_size\":%ld,\"library_path\":", page_size);
        json_escape(lib_path);
        std::printf(",\"dlopen_flags\":\"RTLD_NOW|RTLD_LOCAL\",\"tracking_api_called\":false,\"error\":");
        json_escape(ver_err != nullptr ? ver_err : "vit_api_get_version resolved to NULL");
        std::printf("}\n");
        std::fflush(stdout);
        dlclose(handle);
        return 1;
    }

    const auto get_ver = reinterpret_cast<VitApiGetVersionFn>(ver_sym);
    uint32_t major = 0, minor = 0, patch = 0;
    const int ver_rc = get_ver(&major, &minor, &patch);

    constexpr size_t kNumVitExports = sizeof(kVitExpectedExports) / sizeof(kVitExpectedExports[0]);
    bool export_found[kNumVitExports] = {};
    bool all_exports_found = true;
    for (size_t i = 0; i < kNumVitExports; ++i) {
        dlerror();
        void *s = dlsym(handle, kVitExpectedExports[i]);
        export_found[i] = (s != nullptr && dlerror() == nullptr);
        if (!export_found[i]) {
            all_exports_found = false;
        }
    }

    PhdrCollector phdrs {};
    dl_iterate_phdr(collect_phdr, &phdrs);

    const bool ok = (ver_rc == 0) && all_exports_found;

    std::printf("{");
    std::printf("\"ok\":%s,\"mode\":\"vit\",\"stage\":%s,", ok ? "true" : "false",
                ok ? "\"complete\"" : "\"abi_check\"");
    std::printf("\"machine\":");
    json_escape(machine);
    std::printf(",\"page_size\":%ld,", page_size);
    std::printf("\"library_path\":");
    json_escape(lib_path);
    std::printf(",\"dlopen_flags\":\"RTLD_NOW|RTLD_LOCAL\",");
    std::printf("\"vit_version_rc\":%d,\"vit_version\":[%u,%u,%u],", ver_rc, major, minor, patch);
    std::printf("\"tracking_api_called\":false,");
    print_isolation_json(iso);
    std::printf(",\"found_vit_exports\":[");
    bool first = true;
    for (size_t i = 0; i < kNumVitExports; ++i) {
        if (export_found[i]) {
            if (!first) {
                std::putchar(',');
            }
            first = false;
            json_escape(kVitExpectedExports[i]);
        }
    }
    std::printf("],\"loaded_objects_count\":%d,\"loaded_objects\":[", phdrs.count);
    for (int i = 0; i < phdrs.count; ++i) {
        if (i > 0) {
            std::putchar(',');
        }
        json_escape(phdrs.names[i]);
    }
    std::printf("]}\n");
    std::fflush(stdout);

    const int close_rc = dlclose(handle);
    if (close_rc != 0) {
        std::fprintf(stderr, "dlclose failed: %s\n", dlerror());
        return 1;
    }
    return ok ? 0 : 1;
}

}  // namespace

int main(int argc, char **argv) {
    bool require_watchdog = true;
    bool vit_mode = false;
    const char *target_path = nullptr;

    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--no-watchdog") == 0) {
            require_watchdog = false;
        } else if (std::strcmp(argv[i], "--vit") == 0) {
            vit_mode = true;
        } else if (argv[i][0] == '-') {
            std::fprintf(stderr, "usage: %s [--no-watchdog | --vit] <shared_object_path>\n", argv[0]);
            return 2;
        } else if (target_path == nullptr) {
            target_path = argv[i];
        } else {
            std::fprintf(stderr, "usage: %s [--no-watchdog | --vit] <shared_object_path>\n", argv[0]);
            return 2;
        }
    }
    if (target_path == nullptr) {
        std::fprintf(stderr, "usage: %s [--no-watchdog | --vit] <shared_object_path>\n", argv[0]);
        return 2;
    }

    struct utsname uts {};
    if (uname(&uts) != 0) {
        std::strncpy(uts.machine, "unknown", sizeof(uts.machine) - 1);
    }
    const long page_size = sysconf(_SC_PAGESIZE);
    const IsolationFacts iso = gather_isolation();

    if (vit_mode) {
        return run_vit_mode(target_path, uts.machine, page_size, iso);
    }

    dlerror();
    void *handle = dlopen(target_path, RTLD_NOW | RTLD_LOCAL);
    if (handle == nullptr) {
        const char *err = dlerror();
        std::printf("{\"ok\":false,\"stage\":\"dlopen\",\"machine\":");
        json_escape(uts.machine);
        std::printf(",\"page_size\":%ld,\"driver_path\":", page_size);
        json_escape(target_path);
        std::printf(",\"dlopen_flags\":\"RTLD_NOW|RTLD_LOCAL\",\"init_called\":false,\"error\":");
        json_escape(err != nullptr ? err : "unknown dlopen failure");
        std::printf("}\n");
        std::fflush(stdout);
        return 1;
    }

    dlerror();
    void *sym = dlsym(handle, "HmdDriverFactory");
    const char *sym_err = dlerror();
    if (sym == nullptr || sym_err != nullptr) {
        std::printf("{\"ok\":false,\"stage\":\"dlsym\",\"machine\":");
        json_escape(uts.machine);
        std::printf(",\"page_size\":%ld,\"driver_path\":", page_size);
        json_escape(target_path);
        std::printf(",\"dlopen_flags\":\"RTLD_NOW|RTLD_LOCAL\",\"init_called\":false,\"error\":");
        json_escape(sym_err != nullptr ? sym_err : "HmdDriverFactory resolved to NULL");
        std::printf("}\n");
        std::fflush(stdout);
        dlclose(handle);
        return 1;
    }

    const auto factory = reinterpret_cast<HmdDriverFactoryFn>(sym);

    int server_rc = vr::VRInitError_None;
    void *server_raw = factory(vr::IServerTrackedDeviceProvider_Version, &server_rc);
    auto *server = static_cast<vr::IServerTrackedDeviceProvider *>(server_raw);

    int watchdog_rc = vr::VRInitError_None;
    void *watchdog_raw = factory(vr::IVRWatchdogProvider_Version, &watchdog_rc);

    int unsupported_rc = -1;
    void *unsupported_raw = factory(kUnsupportedInterface, &unsupported_rc);

    const bool server_ok = (server_raw != nullptr) && (server_rc == vr::VRInitError_None);
    const bool watchdog_ok =
        !require_watchdog || ((watchdog_raw != nullptr) && (watchdog_rc == vr::VRInitError_None));
    const bool unsupported_rejected =
        (unsupported_raw == nullptr) && (unsupported_rc == vr::VRInitError_Init_InterfaceNotFound);

    // Read-only virtual query on IServerTrackedDeviceProvider; only invoked once
    // HmdDriverFactory passes supported/unsupported dispatch, and Init() is NEVER called.
    const char *const *reported_ifaces = nullptr;
    if (server != nullptr && server_ok && unsupported_rejected) {
        reported_ifaces = server->GetInterfaceVersions();
    }

    PhdrCollector phdrs {};
    dl_iterate_phdr(collect_phdr, &phdrs);

    const bool ifaces_ok = (reported_ifaces != nullptr) && (reported_ifaces[0] != nullptr);
    const bool ok = server_ok && watchdog_ok && unsupported_rejected && ifaces_ok;

    std::printf("{");
    std::printf("\"ok\":%s,", ok ? "true" : "false");
    std::printf("\"stage\":%s,", ok ? "\"complete\"" : "\"abi_check\"");
    std::printf("\"machine\":");
    json_escape(uts.machine);
    std::printf(",\"page_size\":%ld,", page_size);
    std::printf("\"driver_path\":");
    json_escape(target_path);
    std::printf(",\"dlopen_flags\":\"RTLD_NOW|RTLD_LOCAL\",");
    std::printf("\"server_interface\":");
    json_escape(vr::IServerTrackedDeviceProvider_Version);
    std::printf(",\"server_non_null\":%s,\"server_rc\":%d,", server_raw != nullptr ? "true" : "false", server_rc);
    std::printf("\"watchdog_interface\":");
    json_escape(vr::IVRWatchdogProvider_Version);
    std::printf(",\"watchdog_required\":%s,\"watchdog_non_null\":%s,\"watchdog_rc\":%d,",
                require_watchdog ? "true" : "false",
                watchdog_raw != nullptr ? "true" : "false",
                watchdog_rc);
    std::printf("\"unsupported_interface\":");
    json_escape(kUnsupportedInterface);
    std::printf(",\"unsupported_null\":%s,\"unsupported_rc\":%d,",
                unsupported_raw == nullptr ? "true" : "false",
                unsupported_rc);
    std::printf("\"expected_interface_not_found_rc\":%d,",
                static_cast<int>(vr::VRInitError_Init_InterfaceNotFound));
    std::printf("\"init_called\":false,");
    print_isolation_json(iso);
    std::printf(",\"reported_interface_versions\":[");
    if (reported_ifaces != nullptr) {
        for (int i = 0; i < 64 && reported_ifaces[i] != nullptr; ++i) {
            if (i > 0) {
                std::putchar(',');
            }
            json_escape(reported_ifaces[i]);
        }
    }
    std::printf("],\"loaded_objects_count\":%d,\"loaded_objects\":[", phdrs.count);
    for (int i = 0; i < phdrs.count; ++i) {
        if (i > 0) {
            std::putchar(',');
        }
        json_escape(phdrs.names[i]);
    }
    std::printf("]}\n");
    std::fflush(stdout);

    const int close_rc = dlclose(handle);
    if (close_rc != 0) {
        std::fprintf(stderr, "dlclose failed: %s\n", dlerror());
        return 1;
    }
    return ok ? 0 : 1;
}
