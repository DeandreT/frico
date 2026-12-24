# SPDX-License-Identifier: MIT
"""Parse and evaluate bounded guest console evidence."""

from __future__ import annotations

from dataclasses import dataclass
import re

from ._systemd_manifest import REQUIRED_CRITICAL_MEMBER_DIGEST_FIELDS, SystemdManifest

POWEROFF_PATTERN = re.compile(r"reboot:\s+Power down")

ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


@dataclass(frozen=True)
class ParsedSystemdConsole:
    fields: dict[str, str]
    systemd_banner_seen: bool
    kernel_poweroff_seen: bool
    truncated: bool


def parse_systemd_console(
    console_text: str,
    *,
    systemd_banner_substring: str = "systemd 257.7-2.2-arch running in system mode",
    truncated: bool = False,
) -> ParsedSystemdConsole:
    """Parse structured FRICO_SF_* markers, systemd PID 1 banner, and kernel poweroff."""
    fields: dict[str, str] = {}
    systemd_banner_seen = False
    kernel_poweroff_seen = False

    for raw_line in console_text.splitlines():
        line = ANSI_ESCAPE_RE.sub("", raw_line).rstrip("\r")
        if systemd_banner_substring and systemd_banner_substring in line:
            systemd_banner_seen = True
        if POWEROFF_PATTERN.search(line):
            kernel_poweroff_seen = True
        marker_idx = line.find("FRICO_SF_")
        if marker_idx != -1:
            candidate = line[marker_idx:]
            if "=" in candidate:
                key, value = candidate.split("=", 1)
                if re.fullmatch(r"FRICO_SF_[A-Z0-9_]+", key):
                    fields[key] = value.strip()

    return ParsedSystemdConsole(
        fields=fields,
        systemd_banner_seen=systemd_banner_seen,
        kernel_poweroff_seen=kernel_poweroff_seen,
        truncated=truncated,
    )


def evaluate_systemd_console(
    manifest: SystemdManifest,
    parsed: ParsedSystemdConsole,
    *,
    qemu_exit_code: int | None,
    timed_out: bool,
    check_kernel_prefix: bool = True,
) -> tuple[dict[str, bool], tuple[str, ...]]:
    """Evaluate all required PID 1, AArch64, service-success, deliberate-fail, and shutdown checks.

    Callers running under a separately verified kernel (such as the PICO 4 kernel on
    ``qemu-system-aarch64 -machine virt,gic-version=3``) pass ``check_kernel_prefix=False``
    so only ``kernel_version_prefix`` is delegated to the caller while all 18 userspace,
    PID 1, critical member digest, service, and clean poweroff checks remain enforced.
    """
    facts = manifest.expected_guest_facts
    f = parsed.fields
    checks: dict[str, bool] = {}
    failures: list[str] = []

    def _record(name: str, ok: bool, detail: str) -> None:
        checks[name] = ok
        if not ok:
            failures.append(f"{name}: {detail}")

    _record(
        "not_timed_out", not timed_out, "QEMU guest boot exceeded wall-clock timeout"
    )
    _record(
        "clean_qemu_exit",
        qemu_exit_code == 0,
        f"Expected QEMU exit code 0, got {qemu_exit_code!r}",
    )
    _record(
        "kernel_poweroff_observed",
        parsed.kernel_poweroff_seen,
        "Did not observe Linux kernel 'reboot: Power down' during clean systemd poweroff",
    )
    _record(
        "systemd_pid1_banner_observed",
        parsed.systemd_banner_seen,
        f"Missing systemd PID 1 banner containing {facts.get('systemd_banner_substring')!r}",
    )

    _record(
        "uname_linux_aarch64",
        f.get("FRICO_SF_UNAME_S") == facts.get("uname_s", "Linux")
        and f.get("FRICO_SF_UNAME_M") == facts.get("uname_m", "aarch64"),
        f"Expected Linux/aarch64, got {f.get('FRICO_SF_UNAME_S')!r}/{f.get('FRICO_SF_UNAME_M')!r}",
    )
    if check_kernel_prefix and manifest.kernel.expected_uname_r_prefix:
        _record(
            "kernel_version_prefix",
            f.get("FRICO_SF_UNAME_R", "").startswith(
                manifest.kernel.expected_uname_r_prefix
            ),
            f"Expected uname -r prefix {manifest.kernel.expected_uname_r_prefix!r}, "
            f"got {f.get('FRICO_SF_UNAME_R')!r}",
        )
    _record(
        "pagesize_4096",
        f.get("FRICO_SF_PAGESIZE") == str(facts.get("pagesize", 4096)),
        f"Expected PAGESIZE={facts.get('pagesize', 4096)}, got {f.get('FRICO_SF_PAGESIZE')!r}",
    )
    _record(
        "long_bit_64",
        f.get("FRICO_SF_LONG_BIT") == str(facts.get("long_bit", 64)),
        f"Expected LONG_BIT={facts.get('long_bit', 64)}, got {f.get('FRICO_SF_LONG_BIT')!r}",
    )
    _record(
        "glibc_matches",
        f.get("FRICO_SF_GLIBC_CONF") == str(facts.get("glibc_conf", "glibc 2.42")),
        f"Expected GNU_LIBC_VERSION={facts.get('glibc_conf')!r}, got {f.get('FRICO_SF_GLIBC_CONF')!r}",
    )
    _record(
        "os_release_steamos_holo",
        f.get("FRICO_SF_OS_ID") == str(facts.get("os_release_id", "steamos"))
        and f.get("FRICO_SF_OS_CODENAME")
        == str(facts.get("os_release_codename", "holo")),
        f"Expected os-release steamos/holo, got {f.get('FRICO_SF_OS_ID')!r}/{f.get('FRICO_SF_OS_CODENAME')!r}",
    )
    _record(
        "pid1_comm_systemd",
        f.get("FRICO_SF_PID1_COMM") == str(facts.get("pid1_comm", "systemd")),
        f"Expected /proc/1/comm == 'systemd', got {f.get('FRICO_SF_PID1_COMM')!r}",
    )
    _record(
        "pid1_exe_usr_lib_systemd",
        f.get("FRICO_SF_PID1_EXE")
        == str(facts.get("pid1_exe", "/usr/lib/systemd/systemd")),
        f"Expected /proc/1/exe == '/usr/lib/systemd/systemd', got {f.get('FRICO_SF_PID1_EXE')!r}",
    )
    expected_sc_sub = str(facts.get("systemctl_version_substring", "257.7-2.2-arch"))
    _record(
        "systemctl_version_matches",
        expected_sc_sub in f.get("FRICO_SF_SYSTEMCTL_VERSION", ""),
        f"Expected systemctl --version containing {expected_sc_sub!r}, "
        f"got {f.get('FRICO_SF_SYSTEMCTL_VERSION')!r}",
    )

    digest_mismatches: list[str] = []
    verified_critical = 0
    for field_key, member_path in REQUIRED_CRITICAL_MEMBER_DIGEST_FIELDS:
        spec = manifest.expected_member_digests.get(member_path)
        if spec is None:
            digest_mismatches.append(
                f"{member_path}: missing required expected_member_digests pin in manifest"
            )
            continue
        actual = f.get(field_key, "")
        if actual != spec.sha256:
            digest_mismatches.append(
                f"{member_path}: got {actual!r}, expected {spec.sha256}"
            )
        else:
            verified_critical += 1
    _record(
        "guest_member_digests_match",
        len(digest_mismatches) == 0
        and verified_critical == len(REQUIRED_CRITICAL_MEMBER_DIGEST_FIELDS),
        "; ".join(digest_mismatches) or "ok",
    )

    _record(
        "ok_service_ran",
        f.get("FRICO_SF_OK_SERVICE_RAN") == "1",
        f"Expected FRICO_SF_OK_SERVICE_RAN=1, got {f.get('FRICO_SF_OK_SERVICE_RAN')!r}",
    )
    _record(
        "ok_service_verified_success",
        f.get("FRICO_SF_OK_IS_ACTIVE") == "active"
        and f.get("FRICO_SF_OK_ACTIVE_STATE") == "active"
        and f.get("FRICO_SF_OK_SUB_STATE") == "exited"
        and f.get("FRICO_SF_OK_RESULT") == "success"
        and f.get("FRICO_SF_OK_EXIT_STATUS") == "0",
        "Expected ok service active/exited/success/rc=0, got "
        f"is-active={f.get('FRICO_SF_OK_IS_ACTIVE')!r} "
        f"ActiveState={f.get('FRICO_SF_OK_ACTIVE_STATE')!r} "
        f"SubState={f.get('FRICO_SF_OK_SUB_STATE')!r} "
        f"Result={f.get('FRICO_SF_OK_RESULT')!r} "
        f"ExecMainStatus={f.get('FRICO_SF_OK_EXIT_STATUS')!r}",
    )

    expected_fail_rc = str(facts.get("deliberate_fail_exit_code", 42))
    _record(
        "deliberate_fail_service_ran",
        f.get("FRICO_SF_FAIL_SERVICE_RAN") == "1",
        f"Expected FRICO_SF_FAIL_SERVICE_RAN=1, got {f.get('FRICO_SF_FAIL_SERVICE_RAN')!r}",
    )
    _record(
        "deliberate_fail_service_verified_failed",
        f.get("FRICO_SF_FAIL_IS_FAILED") == "failed"
        and f.get("FRICO_SF_FAIL_ACTIVE_STATE") == "failed"
        and f.get("FRICO_SF_FAIL_SUB_STATE") == "failed"
        and f.get("FRICO_SF_FAIL_RESULT") == "exit-code"
        and f.get("FRICO_SF_FAIL_EXIT_STATUS") == expected_fail_rc,
        f"Expected deliberate-fail service failed/failed/exit-code/rc={expected_fail_rc}, got "
        f"is-failed={f.get('FRICO_SF_FAIL_IS_FAILED')!r} "
        f"ActiveState={f.get('FRICO_SF_FAIL_ACTIVE_STATE')!r} "
        f"SubState={f.get('FRICO_SF_FAIL_SUB_STATE')!r} "
        f"Result={f.get('FRICO_SF_FAIL_RESULT')!r} "
        f"ExecMainStatus={f.get('FRICO_SF_FAIL_EXIT_STATUS')!r}",
    )
    _record(
        "shutdown_requested",
        f.get("FRICO_SF_REPORT_COMPLETE") == "1"
        and f.get("FRICO_SF_SHUTDOWN_REQUEST") == "1",
        "Did not observe FRICO_SF_REPORT_COMPLETE=1 and FRICO_SF_SHUTDOWN_REQUEST=1",
    )

    return checks, tuple(failures)
