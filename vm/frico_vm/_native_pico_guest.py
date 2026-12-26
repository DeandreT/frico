# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Guest-only checks inside the fixed, private systemd root directory."""

from __future__ import annotations

import ctypes
import json
import os
from pathlib import Path
import runpy
import socket
import struct
import subprocess


def read(path: str) -> object:
    return json.loads(Path(path).read_bytes())


def check_credentials() -> None:
    libc = ctypes.CDLL(None)
    if (
        os.getresuid() != (1000,) * 3
        or os.getresgid() != (1000,) * 3
        or os.getgroups()
        or libc.setfsuid(-1) != 1000
        or libc.setfsgid(-1) != 1000
    ):
        raise RuntimeError("Unexpected guest credentials")
    # Linux capability v3: two words each of effective, permitted, inheritable.
    header = (ctypes.c_uint32 * 2)(0x20080522, 0)
    caps = (ctypes.c_uint32 * 6)()
    if libc.capget(header, caps) or any(caps) or libc.prctl(39, 0, 0, 0, 0) != 1:
        raise RuntimeError("Expected zero capabilities and no_new_privs")
    # PR_CAP_AMBIENT_IS_SET through CAP_CHECKPOINT_RESTORE on the pinned kernel.
    if any(libc.prctl(47, 1, cap, 0, 0) != 0 for cap in range(41)):
        raise RuntimeError("Unexpected ambient capabilities")


def main() -> None:
    check_credentials()
    libc = ctypes.CDLL(None)
    if not all(os.statvfs(p).f_flag & os.ST_RDONLY for p in ("/usr", "/etc")):
        raise RuntimeError("Expected read-only guest mounts")
    for case in ("missing-settings", "no-hardware"):
        # The single-threaded child checks all IDs immediately before exec.
        # no_new_privs and the ordinary 0755 probe preserve them. Authenticate
        # the actual JSON writer's PID/UID/GID using kernel credentials too.
        receiver, sender = socket.socketpair()
        with receiver, sender:
            receiver.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            receiver.settimeout(20)
            proc = subprocess.Popen(
                ["/lifecycle", case, "pico-only"],
                env={
                    "FRICO_OPENVR_LIFECYCLE": "1",
                    "SIMULATED_ENABLE": "1",
                    "SIMULATED_LEFT": "wmr",
                    "SIMULATED_RIGHT": "wmr",
                },
                stdout=sender.fileno(),
                preexec_fn=check_credentials,  # noqa: PLW1509 - single-threaded before any guest DSO checks
            )
            sender.close()
            with proc:
                try:
                    rc = proc.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    raise
                raw = bytearray()
                while True:
                    chunk, control, flags, _ = receiver.recvmsg(
                        65536, socket.CMSG_SPACE(12)
                    )
                    if not chunk:
                        break
                    if (
                        flags
                        or control
                        != [
                            (
                                socket.SOL_SOCKET,
                                socket.SCM_CREDENTIALS,
                                struct.pack("iII", proc.pid, 1000, 1000),
                            )
                        ]
                        or len(raw) + len(chunk) > 65536
                    ):
                        raise RuntimeError(
                            "Unexpected lifecycle sender or excessive output"
                        )
                    raw.extend(chunk)
        probe = json.loads(raw)
        probe.pop("driver_log", None)
        result = {"case": case, "exit_code": rc, "probe": probe}
        print("FRICO_PICO_LIFECYCLE=" + json.dumps(result), flush=True)
        if rc:
            raise RuntimeError("Lifecycle failed")

    schema = runpy.run_path("/schema.py")
    driver = "/usr/share/steamvr-monado"
    inputs = driver + "/resources/input/"
    profile = read(inputs + "pico4_controller_profile.json")
    errors = schema["validate_controller_profile"](profile)
    errors.extend(
        schema["validate_remapping"](
            profile, read("/usr/share/pico4/frame-controller-remapping.json")
        )
    )
    remap = Path(inputs + "default_pico_controller_remapping.json")
    if (
        os.readlink(remap) != schema["EXPECTED_REMAPPING_SYMLINK_TARGET"]
        or remap.exists()
    ):
        raise RuntimeError("Expected unresolved SteamVR remapping link")
    errors.extend(
        schema["validate_driver_manifest"](read(driver + "/driver.vrdrivermanifest"))
    )
    errors.extend(
        schema["validate_openvrpaths"](
            read("/usr/share/pico4/openvrpaths.vrpath"), require_user_dirs=True
        )
    )
    for name in ("pico4_vrcompositor_bindings.json", "pico4_vrlink_bindings.json"):
        errors.extend(schema["validate_bindings"](profile, read(inputs + name), name))
    if errors:
        raise RuntimeError(errors)
    libraries = {
        "libbasalt.so": (
            "vit_api_get_version",
            "vit_tracker_create",
            "vit_tracker_destroy",
            "vit_tracker_start",
            "vit_tracker_stop",
            "vit_tracker_get_supported_extensions",
            "vit_tracker_push_imu_sample",
            "vit_tracker_push_img_sample",
            "vit_tracker_pop_pose",
        ),
        "libgtk-x11-2.0.so.0": (
            "gtk_check_version",
            "gtk_init_check",
            "gtk_window_new",
        ),
        "libibus-1.0.so.5": (
            "ibus_init",
            "ibus_bus_new",
            "ibus_input_context_process_key_event",
        ),
    }
    for name, symbols in libraries.items():
        path = "/usr/lib/" + name
        library = ctypes.CDLL(path, mode=os.RTLD_NOW | os.RTLD_LOCAL)
        for symbol in symbols:
            info = (ctypes.c_void_p * 4)()
            if (
                not libc.dladdr(getattr(library, symbol), info)
                or not info[0]
                or not os.path.samefile(ctypes.string_at(info[0]), path)
            ):
                raise RuntimeError(f"Expected {symbol} directly from {name}")
    print("FRICO_PICO_DEPENDENCIES_OK", flush=True)


if __name__ == "__main__":
    main()
