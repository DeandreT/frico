# SPDX-License-Identifier: MIT
"""Compare shipped defaults, then write only our own public client manifest."""

import json
from pathlib import Path
import sys
from typing import Any

APP = "openvr.component.vrcompositor"
GROUPS = {
    "lasermouse": "point",
    "lasermouse_secondary": "handoff",
    "system": "menu",
}
TARGETS = {
    "Pointer": ("lasermouse", "aim", "pose"),
    "LeftClick": ("lasermouse", "select", "boolean"),
    "SwitchLaserHand": ("lasermouse_secondary", "switch", "boolean"),
    "ToggleDashboard": ("system", "toggle", "boolean"),
}


def read(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def check(ok: bool, label: str) -> None:
    if not ok:
        raise ValueError(label)


def prepare(frame: Path, board: Path, run: Path) -> None:
    config = frame / "opt/steamvr/resources/config"
    inputs = board / "usr/share/steamvr-monado/resources/input"
    apps = read(config / "runtime.vrmanifest")["applications"]
    (app,) = (item for item in apps if item.get("app_key") == APP)
    check(app["action_manifest_path"] == "vrcompositor_actions.json", "app manifest")
    manifest = read(config / "vrcompositor_actions.json")
    sets = {s["name"]: s["usage"] for s in manifest["action_sets"]}
    actions = {a["name"]: a["type"] for a in manifest["actions"]}
    owned = {"action_sets": [], "actions": [], "default_bindings": []}
    for group, alias in GROUPS.items():
        check(sets[f"/actions/{group}"] == "single", group)
        owned["action_sets"].append({"name": f"/actions/{alias}", "usage": "single"})
    for name, (group, alias, kind) in TARGETS.items():
        check(actions[f"/actions/{group}/in/{name}"] == kind, name)
        owned["actions"].append(
            {"name": f"/actions/{GROUPS[group]}/in/{alias}", "type": kind}
        )

    for device, controller, stem in (
        ("hmd", "pico4_hmd", "pico4_hmd"),
        ("controller", "pico_controller", "pico4"),
    ):
        profile = read(inputs / f"pico4_{device}_profile.json")
        check(profile["controller_type"] == controller, device)
        (url,) = (
            b["binding_url"] for b in profile["default_bindings"] if b["app_key"] == APP
        )
        check(url == f"{stem}_vrcompositor_bindings.json", device)
        binding = read(inputs / url)
        check(
            binding["app_key"] == APP and binding["controller_type"] == controller, url
        )
        groups = {}
        routes = (
            [
                ("/user/head", "/pose/raw", "Pointer"),
                ("/user/head", "/input/volume_up", "LeftClick"),
                ("/user/head", "/input/volume_down", "ToggleDashboard"),
                ("/user/head", "/input/head_control", "SwitchLaserHand"),
                ("/user/head", "/input/volume_up", "SwitchLaserHand"),
            ]
            if device == "hmd"
            else [
                (f"/user/hand/{side}", path, name)
                for side in ("left", "right")
                for path, name in (
                    ("/pose/aim", "Pointer"),
                    ("/input/trigger", "LeftClick"),
                    ("/input/trigger", "SwitchLaserHand"),
                )
            ]
        )
        for root, path, name in routes:
            group, alias, kind = TARGETS[name]
            pose = kind == "pose"
            source = profile["input_source"][path]
            trigger = path == "/input/trigger"
            expected = "pose" if pose else "trigger" if trigger else "button"
            check(
                source["type"] == expected and (pose or source.get("click") is True),
                path,
            )
            section = "poses" if pose else "sources"
            entries = binding["bindings"][f"/actions/{group}"][section]
            dest = f"/actions/{group}/in/{name}"
            (entry,) = (
                e
                for e in entries
                if e["path"] == root + path
                and (e if pose else e["inputs"].get("click", {})).get("output") == dest
            )
            output = {"output": f"/actions/{GROUPS[group]}/in/{alias}"}
            item = {"path": root + path}
            if pose:
                item.update(output)
            else:
                check(entry["mode"] == "button", dest)
                item.update(mode="button", inputs={"click": output})
                if trigger:
                    primary = name == "LeftClick"
                    params = {
                        "click_activate_threshold": "0.65" if primary else "0.7",
                        "click_deactivate_threshold": "0.6" if primary else "0.65",
                    }
                    if not primary:
                        params["haptic_amplitude"] = "0"
                    check(entry["parameters"] == params, dest)
                    item["parameters"] = params
            groups.setdefault(f"/actions/{GROUPS[group]}", {}).setdefault(
                section, []
            ).append(item)
        filename = f"first_{device}.json"
        owned["default_bindings"].append(
            {"controller_type": controller, "binding_url": filename}
        )
        with (run / filename).open("x") as out:
            json.dump(
                {
                    "action_manifest_version": 0,
                    "controller_type": controller,
                    "name": "Frico first use",
                    "bindings": groups,
                },
                out,
            )
    with (run / "first_use.json").open("x") as out:
        json.dump(owned, out)
    print("First-use manifest and profile routes verified")


if __name__ == "__main__":
    prepare(*(Path(arg) for arg in sys.argv[1:]))
