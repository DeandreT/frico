#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Compose the private unpacked Frame overlay. Never install into the input."""

import argparse
import hashlib
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

DECK = "usr/share/deckard/"
UNIT = "usr/lib/systemd/user/steam.service"
DESKTOP = "usr/lib/steam/bin_steam.sh"
HELPER = "/usr/libexec/frico/steam-repair"
ARCHIVE = "usr/lib/steam/steam.tar.zst"
PINS = {
    DECK
    + "steam-health-check": "fe33a1cf64ac1de1010cc0d97009b0be66478feb12dfb2d6c9f27f3818f59278",
    DECK
    + "steamvr-health-check": "38605aba6c167f33622e8c2449188321065bf13d68c6502da6beb63fd14ac13b",
    DECK
    + "steamvr_first_init.sh": "273f6228f39e2325184b01126ae94bd3d2dd5def109b2aa09d637a61162e376e",
    DECK
    + "select_steam.sh": "366640a91bc5595d8deec051d3516d03e22059e3b9c5e84bb0f86faeda705a35",
    DECK
    + "RUNSTEAM.sh": "4bbfbcafad27a886e7be17ba7e18d524fc989043d053146d5d5cfdd50464b01c",
    UNIT: "459558a34a695062cf4bc76e78e393e038ddf43921f9ae4be25bd7c10d7f7339",
    "usr/lib/systemd/user/steamvr.service": "aafbd2844a4b2781505b1a2f76ec945618548b507e9ea5669b868e024c6e87b5",
    "usr/bin/steamvr": "735117481d95c34944a123fe51710a6b333d6103b711f50015fc9a90aa508f7a",
    DESKTOP: "21415854a0486142e1d8e997ad164694e1b3490beb48c042859968fddab7a3bf",
    ARCHIVE: "c81b576cf6fef747099363a68644fe048b044da465f4ded3ecabd913fc79f148",
}
DEFAULT = "0.3.0"
# One complete input set per release. Never accept individual alternatives.
PROFILES = {
    DEFAULT: PINS,
    "0.5.11": {
        **PINS,
        DECK
        + "steam-health-check": "e5f752a99b4ecf418d43b6b5034e95db7e23964b8974e778b1e45c6a2f2f1135",
        DECK
        + "RUNSTEAM.sh": "bfa88563b2eab917ba915b3d2434fdd428631b665e68f4d0bb83a179c6a71569",
        "usr/lib/systemd/user/steamvr.service": "27ae443535018cf37923f116247e3531f3fbead7a9090aa8083626ddcd24f3f0",
        ARCHIVE: "835e745be9524f2a21140984ae6c20e5b49d1b0ac34acf3d3544a67e13713df2",
    },
}


def adapt(path: str, text: str) -> str:
    # Only the pinned copies reach here. Preserve the original sideload branch.
    if path == DECK + "steam-health-check":
        start = text.index("function do_repair()")
        guard = text.index("    if steam_is_sideloaded;", start)
        end = text.index("    fi\n", guard) + 7
        text = (
            text[:start]
            + "function do_repair() {\n"
            + text[guard:end]
            + f"    {HELPER} request || exit 1\n}}\n\n"
            + text[text.index("function handle_started()", end) :]
        )
        return text.replace("repairing...", "requesting repair...")
    if path == DECK + "steamvr_first_init.sh":
        text = text.replace(
            "/usr/share/deckard/openvrpaths.vrpath",
            "/usr/share/pico4/openvrpaths.vrpath",
        )
    if path in (DECK + "steamvr-health-check", DECK + "steamvr_first_init.sh"):
        return text.replace(
            "steam-health-check --repair-now\n",
            "steam-health-check --repair-now || exit 1\n",
        )
    if path == UNIT:
        text = re.sub(
            r"^ExecStartPre=.*cp -u .*RUNSTEAM\.sh.*$",
            f"ExecStartPre={HELPER} prepare",
            text,
            flags=re.MULTILINE,
        )
        return text.replace("ExecStart=", f"ExecStart={HELPER} launch ")
    if path == DESKTOP:
        return re.sub(r"^exec ", f"exec {HELPER} desktop ", text, flags=re.MULTILINE)
    raise ValueError(path)


def stage(
    root: Path, output: Path, *, early_pending: bool = False, profile: str = DEFAULT
) -> None:
    if profile not in PROFILES or (early_pending and profile != DEFAULT):
        raise ValueError("unsupported Steam repair profile or login experiment")
    if (
        output.exists()
        or output.is_symlink()
        or output.resolve().is_relative_to(root.resolve())
    ):
        raise ValueError("use a fresh output outside the stock root")
    if (root / "usr/local/steam/steam.sh").exists():
        raise ValueError("expected unpacked Frame")
    for name, expected in PROFILES[profile].items():
        source = root / name
        if source.resolve() != root.resolve() / name or not source.is_file():
            raise ValueError(f"unexpected input: {name}")
        with source.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != expected:
                raise ValueError(f"unrecognized input: {name}")

    # Only directory ancestors need checking. GNU tar replaces leaf links.
    names = subprocess.check_output(
        ["/usr/bin/tar", "tf", root / ARCHIVE], env={"PATH": "/usr/bin"}, text=True
    )
    with TemporaryDirectory(dir=output.parent) as tmp:
        tree = Path(tmp) / "overlay"
        for name in (
            DECK + "steam-health-check",
            DECK + "steamvr-health-check",
            DECK + "steamvr_first_init.sh",
            UNIT,
            DESKTOP,
        ):
            dest = tree / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(adapt(name, (root / name).read_text()))
            dest.chmod(0o644 if name == UNIT else 0o755)
        helper = tree / HELPER.lstrip("/")
        helper.parent.mkdir(parents=True)
        helper.write_bytes(Path(__file__).with_name("repair.py").read_bytes())
        helper.chmod(0o755)
        helper.with_suffix(".dirs").write_text(
            "".join(line for line in names.splitlines(True) if line.endswith("/\n"))
        )
        if early_pending:
            units = (tree / UNIT).parent
            for role in ("login", "pending"):
                unit = units / f"frico-steam-{role}.service"
                unit.write_bytes(Path(__file__).with_name(unit.name).read_bytes())
                unit.chmod(0o644)
            wants = units / "gamescope-session.target.wants"
            wants.mkdir()
            name = "frico-steam-pending.service"
            (wants / name).symlink_to("../" + name)
        tree.rename(output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--profile", choices=PROFILES, default=DEFAULT)
    parser.add_argument("--early-pending", action="store_true")
    args = parser.parse_args()
    stage(
        args.base_root,
        args.output,
        early_pending=args.early_pending,
        profile=args.profile,
    )
