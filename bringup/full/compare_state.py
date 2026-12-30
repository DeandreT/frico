# SPDX-License-Identifier: MIT
"""Compare generated state records with both host parsers and permanentcheck."""

from dataclasses import replace
import gzip
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from compare_permanent import INIT, profile
from frico_vm.initramfs import encode_cpio_newc
from state_spec import GUARD_SHA256, StateSpec, parse

HERE = Path(__file__).resolve().parent
READER = """
#[allow(dead_code)]
#[path = "src/state_spec.rs"]
mod state_spec;

fn main() {
    use std::io::Read;
    let mut raw = Vec::new();
    std::io::stdin().read_to_end(&mut raw).unwrap();
    match state_spec::parse(&raw) {
        Ok(state) => println!("{}", state.prefix.unwrap_or(0)),
        Err(_) => println!("bad"),
    }
}
"""


def cases() -> dict[bytes, str]:
    records = {}
    for line in (HERE / "state_spec.vectors").read_text().splitlines():
        expected, template = line.split(" ", 1)
        raw = (
            template.format(id="a" * 32, root="b" * 64, guard=GUARD_SHA256)
            .encode()
            .decode("unicode_escape")
            .encode()
        )
        records[raw] = expected
    state = StateSpec("0123456789abcdef" * 2, "f0" * 32, 8192)
    for prefix in (8192, 12288, 1 << 32, (1 << 40) - 4096, 1 << 40):
        records[replace(state, prefix=prefix).encode()] = str(prefix)
    good = state.encode()
    for end in range(len(good)):
        records[good[:end]] = "bad"
    for value in (
        b"+8192",
        b"8192 ",
        b"8_192",
        b"-8192",
        b"8193",
        b"1099511631872",
        b"18446744073709551615",
        b"18446744073709551616",
        b"9" * 40,
    ):
        records[good.replace(b"8192", value, 1)] = "bad"
    for before, after in (
        (state.identity.encode(), b"0" * 31),
        (state.identity.encode(), b"g" * 32),
        (state.measurement.encode(), b"F" * 64),
        (state.measurement.encode(), b"\xff" * 64),
        (b"4096 4096", b"04096 4096"),
        (b"4096 4096", b"4096 4096 "),
        (b"4096 4096", b"4096\t4096"),
        (b"\n", b"\r\n"),
        (GUARD_SHA256.encode(), b"0" * 64),
    ):
        records[good.replace(before, after)] = "bad"
    records[good.ljust(257, b"\0")] = "bad"
    return records


def compare(exe: Path, rust: Path) -> None:
    entries = profile(INIT, [])
    records = {raw: (value, value) for raw, value in cases().items()}
    # Legacy only: Rust accepts uppercase; Python splitlines accepts bare CR.
    records[b"A" * 32 + b"\n" + b"b" * 64 + b"\n"] = ("bad", "0")
    records[b"a" * 32 + b"\r" + b"b" * 64 + b"\r"] = ("0", "bad")
    for index, (raw, (expected, rust_expected)) in enumerate(records.items()):
        try:
            python = str(parse(raw).prefix or 0)
        except ValueError:
            python = "bad"
        result = subprocess.run(
            [rust], input=raw, capture_output=True, check=True, timeout=5
        )
        if python != expected or result.stdout != f"{rust_expected}\n".encode():
            raise AssertionError(f"state reference mismatch at {index}")
        archive = [
            replace(e, data=raw) if e.path == "state.spec" else e for e in entries
        ]
        payload = encode_cpio_newc(archive)
        check = subprocess.run(
            [exe],
            input=gzip.compress(payload, mtime=0),
            capture_output=True,
            check=False,
            timeout=10,
        )
        # Both general parsers support legacy records. Permanent PID 1 requires Some.
        if expected in ("bad", "0"):
            reason = b"invalid guarded state:" if raw else b"wrong length:"
            if (
                check.returncode != 1
                or check.stdout
                or not check.stderr.startswith(reason)
            ):
                raise AssertionError(f"expected state refusal at {index}")
        elif (
            check.returncode
            or check.stderr
            or json.loads(check.stdout)
            != {
                "end": len(payload),
                "members": [
                    {"name": e.path, "mode": e.mode, "length": len(e.data)}
                    for e in archive
                ],
            }
        ):
            raise AssertionError(f"expected inventory only at {index}")
    print(f"Checked {len(records)} synthetic state records")


if __name__ == "__main__":
    with TemporaryDirectory() as scratch:
        binary = Path(scratch).resolve() / "reference"
        subprocess.run(
            [
                "rustc",
                "+nightly",
                "--edition=2024",
                "-Zthreads=4",
                "-Clink-arg=-fuse-ld=mold",
                "-",
                "-o",
                binary,
            ],
            cwd=HERE,
            input=READER.encode(),
            check=True,
        )
        compare(Path(sys.argv[1]).resolve(strict=True), binary)
