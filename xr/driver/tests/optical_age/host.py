# SPDX-License-Identifier: MIT
"""Adapt an isolated copy of the frozen standalone test host, never the driver."""

from pathlib import Path
import subprocess

revision = "6a09c5f064d1bee6fa4f3f8e950f22fe182f3b65"


def source(path: str) -> str:
    return subprocess.check_output(
        [
            "git",
            "-C",
            str(Path(__file__).resolve().parent),
            "show",
            revision + ":xr/driver/" + path,
        ],
        text=True,
    )


Path("lifecycle.cpp").write_text(source("src/frico_openvr_lifecycle.cpp"))
host = source("tests/driver_callbacks.cpp")


def replace(old: str, new: str) -> None:
    global host
    assert host.count(old) == 1
    host = host.replace(old, new)


replace("../src/frico_openvr_lifecycle.cpp", "lifecycle.cpp")
replace(
    "static constexpr unsigned capacity",
    """
extern "C" {
void bind_observer(void *);
void prepare_inputs();
void finish_inputs();
void export_age();
void set_origin(long);
void pair_callback(unsigned);
int duration_ms();
}
static constexpr unsigned capacity""",
)
replace(
    "Stream &s = trace->streams[index];",
    """pair_callback(expected_role[index]);
    Stream &s = trace->streams[index];""",
)
replace(
    '!setenv("PICO4_SLAM", "0", 1)',
    """!setenv("PICO4_SLAM", "1", 1)
           && !setenv("PICO4_ROOMVIEW_RGB", "0", 1)
           && !setenv("PICO4_CTRACK", "1", 1)
           && !setenv("PICO4_LOG", "info", 1)""",
)
replace(
    "int error = 0;",
    """prepare_inputs();
    bind_observer(plugin);
    int error = 0;""",
)
replace(
    'fprintf(f, "%ld\\n", trace->tick',
    """assert(trace->after - trace->before <= 2000000);
    set_origin(start);
    fprintf(f, "%ld\\n", trace->tick""",
)
replace("18000000000L", "duration_ms() * 1000000L")
replace(
    "fclose(maps);",
    """fclose(maps);
    finish_inputs();
    export_age();""",
)
replace("alarm(45);", "alarm(150);")
host = (
    host[: host.index('    FILE *out = fopen("callbacks"')]
    + """
    for (int i = 0; i < 3; ++i) {
        auto &s = trace->streams[i];
        printf("AGE role %u %u %u %u\\n", s.role, s.count, s.completed, s.late);
        ok &= s.count && s.completed == s.count && !s.late;
    }
    if (ok) puts("AGE lifecycle passed");
    reboot(RB_POWER_OFF);
}
"""
)
Path("host.cpp").write_text(host)
