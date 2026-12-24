# SPDX-License-Identifier: MIT
"""Synthetic backup protocol and archive test fixtures."""

from collections.abc import Mapping
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
from typing import Any, final

from tests.test_probe_mock_adb import _pico4_device_fixture

from frico.backup import (
    PAYLOAD_DIRNAME,
    SNAPSHOT_MANIFEST_FILENAME,
    SNAPSHOT_MANIFEST_SCHEMA_VERSION,
)
from frico.cli import main

_FAKE_BACKUP_ADB_SCRIPT = """#!{python}
import base64
import json
import os
import sys
import time

state_path = os.environ["FRICO_BACKUP_ADB_STATE"]
log_path = os.environ["FRICO_BACKUP_ADB_LOG"]

with open(state_path, "r", encoding="utf-8") as fh:
    state = json.load(fh)

args = sys.argv[1:]
with open(log_path, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(args) + "\\n")

if "ANDROID_SERIAL" in os.environ:
    sys.stderr.write("error: ANDROID_SERIAL leaked to child adb env\\n")
    raise SystemExit(98)

if args == ["devices", "-l"]:
    if state.get("devices_fail"):
        sys.stderr.write("adb daemon failed\\n")
        raise SystemExit(1)
    sys.stdout.write("List of devices attached\\n")
    for dev in state.get("devices", []):
        meta = dev.get("devices_l_meta", "usb:1-9")
        suffix = f" {{meta}}" if meta else ""
        sys.stdout.write(f"{{dev['serial']}}\\t{{dev['state']}}{{suffix}}\\n")
    raise SystemExit(0)

if args == ["host-features"]:
    sys.stdout.write(",".join(state.get("host_features", ["shell_v2", "cmd"])) + "\\n")
    raise SystemExit(0)

if args == ["-d", "get-serialno"]:
    usb_serials = [
        d["serial"]
        for d in state.get("devices", [])
        if d.get("is_usb_for_dash_d", False) and d.get("state") == "device"
    ]
    if len(usb_serials) == 1:
        sys.stdout.write(usb_serials[0] + "\\n")
        raise SystemExit(0)
    sys.stderr.write("error: no unique usb device\\n")
    raise SystemExit(1)

if len(args) >= 3 and args[0] == "-s":
    serial = args[1]
    cmd = args[2:]
    dev = next((d for d in state.get("devices", []) if d["serial"] == serial), None)
    if dev is None:
        sys.stderr.write("error: device not found\\n")
        raise SystemExit(1)

    if cmd == ["get-state"]:
        sys.stdout.write(dev.get("get_state", dev["state"]) + "\\n")
        raise SystemExit(0)

    if cmd == ["get-devpath"]:
        sys.stdout.write(dev.get("devpath", "usb:1-9") + "\\n")
        raise SystemExit(0)

    if len(cmd) == 3 and cmd[0] == "shell" and cmd[1] == "getprop":
        sys.stdout.write(dev.get("props", {{}}).get(cmd[2], "") + "\\n")
        raise SystemExit(0)

    if len(cmd) == 3 and cmd[0] == "shell" and cmd[1] == "uname":
        sys.stdout.write(dev.get("uname", {{}}).get(cmd[2], "") + "\\n")
        raise SystemExit(0)

    if len(cmd) == 3 and cmd[0] == "shell" and cmd[1] == "cat":
        entry = dev.get("proc", {{}}).get(cmd[2])
        if entry is None:
            sys.stderr.write("cat: No such file or directory\\n")
            raise SystemExit(1)
        if isinstance(entry, list):
            sys.stdout.buffer.write(bytes(entry))
        else:
            sys.stdout.write(str(entry))
        raise SystemExit(0)

    # Static inventory shell command (rigidly requires explicit `-T` non-PTY flag)
    if len(cmd) == 3 and cmd[0] == "shell" and cmd[1] == "-T":
        inv_cfg = dev.get("inventory", {{}})
        count_file = state_path + ".invcount"
        call_idx = 0
        if os.path.exists(count_file):
            with open(count_file, "r", encoding="utf-8") as cf:
                call_idx = int(cf.read().strip() or "0")
        with open(count_file, "w", encoding="utf-8") as cf:
            cf.write(str(call_idx + 1))

        delay = float(inv_cfg.get("delay_seconds", 0.0))
        if delay > 0:
            time.sleep(delay)

        if inv_cfg.get("fail_rc"):
            sys.stderr.write("remote inventory error SECRET_STDERR_PATH=/home/alice/x\\n")
            raise SystemExit(int(inv_cfg["fail_rc"]))

        if inv_cfg.get("raw_b64") is not None:
            sys.stdout.buffer.write(base64.b64decode(inv_cfg["raw_b64"]))
            raise SystemExit(0)

        if inv_cfg.get("oversized_bytes"):
            target = int(inv_cfg["oversized_bytes"])
            chunk = b"F\\x001\\x001\\x00/storage/emulated/0/DCIM/a.bin\\x00" * 1024
            sent = 0
            while sent < target:
                sys.stdout.buffer.write(chunk)
                sys.stdout.buffer.flush()
                sent += len(chunk)
            raise SystemExit(0)

        records = (
            inv_cfg.get("second_call_records")
            if call_idx >= 1 and "second_call_records" in inv_cfg
            else inv_cfg.get("records", [])
        )
        out = bytearray()
        for rec in records:
            kind, size, mtime, path_val = rec
            out.extend(str(kind).encode("ascii") + b"\\x00")
            out.extend(str(size).encode("ascii") + b"\\x00")
            out.extend(str(mtime).encode("ascii") + b"\\x00")
            out.extend(str(path_val).encode("utf-8") + b"\\x00")
        if not inv_cfg.get("omit_end", False):
            out.extend(b"END\\x000\\x000\\x00OK\\x00")
        if inv_cfg.get("truncate_bytes"):
            out = out[: int(inv_cfg["truncate_bytes"])]
        sys.stdout.buffer.write(bytes(out))
        raise SystemExit(0)

    # Binary sync file pull (never shell)
    if len(cmd) == 3 and cmd[0] == "pull":
        remote_path = cmd[1]
        local_path = cmd[2]
        pull_cfg = dev.get("pull", {{}})

        delay = float(pull_cfg.get("delay_seconds", 0.0))
        if delay > 0:
            time.sleep(delay)

        if pull_cfg.get("fail_rc"):
            sys.stderr.write("adb: error: pull failed for " + remote_path + "\\n")
            raise SystemExit(int(pull_cfg["fail_rc"]))

        if pull_cfg.get("create_symlink_to"):
            os.symlink(pull_cfg["create_symlink_to"], local_path)
            raise SystemExit(0)

        if pull_cfg.get("skip_write"):
            raise SystemExit(0)

        files_map = dev.get("files_b64", {{}})
        if remote_path not in files_map:
            sys.stderr.write("adb: error: remote object does not exist\\n")
            raise SystemExit(1)

        data = base64.b64decode(files_map[remote_path])
        if pull_cfg.get("truncate_rel") and remote_path.endswith(pull_cfg["truncate_rel"]):
            data = data[:-3] if len(data) >= 3 else b""
        if pull_cfg.get("oversize_rel") and remote_path.endswith(pull_cfg["oversize_rel"]):
            data = data + b"EXTRA_BYTES_OVER_LIMIT"

        with open(local_path, "wb") as out_fh:
            out_fh.write(data)
        raise SystemExit(0)

sys.stderr.write(f"unexpected adb command: {{args}}\\n")
raise SystemExit(99)
"""


def _b64(data: bytes) -> str:
    import base64

    return base64.b64encode(data).decode("ascii")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@final
class _FakeAdbHarness:
    """Isolated temporary directory and fake ADB executable for backup tests."""

    def __init__(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="frico-backup-test-")
        self.root = Path(self._tmp.name)
        os.chmod(self.root, 0o700)
        self.adb_bin = self.root / "fake-adb"
        self.state_file = self.root / "state.json"
        self.log_file = self.root / "adb.log.jsonl"
        self.adb_bin.write_text(
            _FAKE_BACKUP_ADB_SCRIPT.format(python=sys.executable),
            encoding="utf-8",
        )
        self.adb_bin.chmod(0o700)
        self._saved_env: dict[str, str | None] = {}

    def __enter__(self) -> "_FakeAdbHarness":
        keys = (
            "FRICO_BACKUP_ADB_STATE",
            "FRICO_BACKUP_ADB_LOG",
            "ADB_SERVER_SOCKET",
            "ANDROID_ADB_SERVER_ADDRESS",
            "ANDROID_ADB_SERVER_HOST",
            "ADB_HOST",
            "ANDROID_ADB_SERVER_PORT",
            "ANDROID_SERIAL",
        )
        self._saved_env = {k: os.environ.get(k) for k in keys}
        os.environ["FRICO_BACKUP_ADB_STATE"] = str(self.state_file)
        os.environ["FRICO_BACKUP_ADB_LOG"] = str(self.log_file)
        for k in keys[2:]:
            os.environ.pop(k, None)
        return self

    def __exit__(self, *exc: object) -> None:
        for k, v in self._saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._tmp.cleanup()

    def write_state(self, state: dict[str, object]) -> None:
        self.state_file.write_text(json.dumps(state), encoding="utf-8")
        inv_counter = Path(str(self.state_file) + ".invcount")
        if inv_counter.exists():
            inv_counter.unlink()
        if self.log_file.exists():
            self.log_file.unlink()

    def read_log(self) -> list[list[str]]:
        if not self.log_file.exists():
            return []
        return [
            json.loads(line)
            for line in self.log_file.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]


def _make_pico4_with_files(
    serial: str = "PA8110SECRET99",
    *,
    files: dict[str, bytes] | None = None,
    extra_records: list[list[object]] | None = None,
    inventory_opts: dict[str, object] | None = None,
    pull_opts: dict[str, object] | None = None,
) -> dict[str, Any]:
    dev = _pico4_device_fixture(serial)
    dev["devices_l_meta"] = "usb:1-9"
    dev["devpath"] = "usb:1-9"
    if files is None:
        files = {
            "DCIM/SUPER_PRIVATE_SHOT_777.png": b"\x89PNG\r\n\x1a\n" + b"A" * 128,
            "Pictures/Screenshots/shot $(id); 'a' \"b\".png": b"SHELL-SAFE-BYTES-0123",
            "Movies/capture.mp4": b"\x00\x00\x00\x18ftypmp42" + b"V" * 256,
            "Recordings/voice.ogg": b"OggS" + b"R" * 40,
            "Documents/empty.txt": b"",
            "Download/manual.pdf": b"%PDF-1.7\n" + b"D" * 64,
            "download/pico-note.txt": b"lowercase-download-ok\n",
            "Music/track.flac": b"fLaC" + b"M" * 32,
        }
    records: list[list[object]] = []
    files_b64: dict[str, str] = {}
    for idx, (rel, content) in enumerate(files.items()):
        remote = f"/storage/emulated/0/{rel}"
        records.append(["F", len(content), 1700000000 + idx, remote])
        files_b64[remote] = _b64(content)
    if extra_records:
        records.extend(extra_records)

    inv_cfg: dict[str, object] = {"records": records}
    if inventory_opts:
        inv_cfg.update(inventory_opts)
    dev["inventory"] = inv_cfg
    dev["files_b64"] = files_b64
    if pull_opts:
        dev["pull"] = dict(pull_opts)
    return dev


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = main(argv)
    return rc, out.getvalue(), err.getvalue()


def _write_synthetic_snapshot(
    snap_dir: Path,
    files: dict[str, bytes],
    *,
    per_file_meta: Mapping[str, Mapping[str, object]] | None = None,
    extra_top_meta: Mapping[str, object] | None = None,
    manifest_overrides: Mapping[str, object] | None = None,
) -> dict[str, object]:
    """Create a private (0700/0600) synthetic owner shared-storage snapshot fixture."""
    snap_dir.mkdir(mode=0o700)
    os.chmod(snap_dir, 0o700)
    files_root = snap_dir / PAYLOAD_DIRNAME
    files_root.mkdir(mode=0o700)
    os.chmod(files_root, 0o700)

    records: list[dict[str, object]] = []
    total_bytes = 0
    meta_map = per_file_meta or {}

    for relpath, content in sorted(files.items()):
        parts = relpath.split("/")
        cur = files_root
        for subdir in parts[:-1]:
            cur = cur / subdir
            cur.mkdir(mode=0o700, exist_ok=True)
            os.chmod(cur, 0o700)
        fpath = cur / parts[-1]
        fpath.write_bytes(content)
        os.chmod(fpath, 0o600)

        rec: dict[str, object] = {
            "relpath": relpath,
            "size": len(content),
            "sha256": hashlib.sha256(content).hexdigest(),
            "source_digest_status": "matched",
            "source_sha256_verified": True,
        }
        if relpath in meta_map:
            rec.update(meta_map[relpath])
        records.append(rec)
        total_bytes += len(content)

    manifest: dict[str, object] = {
        "schema_version": SNAPSHOT_MANIFEST_SCHEMA_VERSION,
        "payload_root": PAYLOAD_DIRNAME,
        "source_root": "/storage/emulated/0",
        "full_os_or_internal_data_backup": False,
        "is_frico_allowlist_backup": False,
        "implies_install_readiness": False,
        "file_count": len(records),
        "total_bytes": total_bytes,
        "files": records,
    }
    if extra_top_meta:
        manifest.update(extra_top_meta)
    if manifest_overrides:
        manifest.update(manifest_overrides)

    manifest_path = snap_dir / SNAPSHOT_MANIFEST_FILENAME
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    os.chmod(manifest_path, 0o600)
    return manifest
