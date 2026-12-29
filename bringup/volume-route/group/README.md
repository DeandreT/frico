# Grouped volume keys without a session

This native control uses two generated wlroots keyboards. It opens no input
device and creates no display, Wayland client, session or audio endpoint.
Run it separately from the seat, EIS and DRM fixtures.

## Local inputs

Use a local [Gamescope tree at ea3579ed612151eaa005d526a2533e8932854f58](https://github.com/ValveSoftware/gamescope/tree/ea3579ed612151eaa005d526a2533e8932854f58)
and a private, executable scratch directory outside the repository. Only
`LICENSE`, `src/wlserver.cpp` and `src/steamcompmgr.cpp` are needed. From
this directory:

```bash
bash check.sh "$GAMESCOPE" "$SCRATCH"
```

The runner checks whole-file SHA-256 pins on local copies before extracting
the [key callback](https://github.com/ValveSoftware/gamescope/blob/ea3579ed/src/wlserver.cpp#L288-L337)
and [surface lookup](https://github.com/ValveSoftware/gamescope/blob/ea3579ed/src/steamcompmgr.cpp#L9743-L9749)
unchanged. It retains the upstream license and original file notices in
disposable staging. Keep the extracted sources and executable private.
The runner removes the staging directory on exit. A changed input must
fail before extraction or compilation.

Use Linux x86-64, GCC 16.2.1 in C++20 mode and the development packages
checked by the runner: wlroots 0.20.3, libxkbcommon 1.13.3, Wayland server
1.26.0 and xkeyboard-config 2.49. The
[Gamescope gitlink](https://github.com/ValveSoftware/gamescope/tree/ea3579ed/subprojects)
points to wlroots `d783533489e1f75d6886c2ab5c5960090ef268f8` (0.20.2).
Its `types/wlr_keyboard.c`, `types/wlr_keyboard_group.c`,
`types/seat/wlr_seat_keyboard.c` and `backend/libinput/keyboard.c` match
the upstream 0.20.3 source bytes. The [Frame package lock](https://github.com/overpressure/packages/blob/a7886717/headsets/phoenix/steamos/packages.lock)
uses libxkbcommon 1.13.2 and xkeyboard-config 2.46. This control cannot
verify shipped binary equivalence or a user's layout.

## What the checks mean

The executable runs with a five-second timeout, an empty environment apart
from disposable home and runtime paths, and only `/usr/share/X11/xkb` for
evdev/pc105/us rules, empty variant and options. Group repeat is 25/600.
Each supplied event has a synthetic millisecond tick and `update_state=true`.
The member listener precedes the group listener. The group observer checks
the symbol before returning to [wlroots' XKB update](https://gitlab.freedesktop.org/wlroots/wlroots/-/blob/d783533489e1f75d6886c2ab5c5960090ef268f8/types/wlr_keyboard.c#L110-130):
PMIC `pm8941_resin` 115 → 123 → Raise and GPIO `gpio-keys` 114 → 122 → Lower.

The trace checks call order and arguments for every supplied edge:
`M` member, `G` group, `0` server lookup, `A`/`B`/`P`/`-` focus request
(two generated destinations, prior focus, null), `K` select group keyboard,
`N` followed by the destination identity, `H` hotkey call and `C` input
counter. Server one has a distinct decoy. The fixture changes the server-zero
main surface between press and release, removes each lookup prerequisite,
and exercises both scripted hotkey results. A fallback press followed by
a routed release checks erasure of a seeded hotkey entry.

`HAVE_SESSION=0` excludes VT switching. Surface structures, focus requests,
seat calls, hotkey results and counter updates are fixture boundaries.
The null restoration case records only the request: the real
[seat enter API](https://gitlab.freedesktop.org/wlroots/wlroots/-/blob/d783533489e1f75d6886c2ab5c5960090ef268f8/types/seat/wlr_seat_keyboard.c#L304-321)
requires a non-null surface. No focus change, binding execution, Xwayland
receipt or Steam dispatch follows from a notification request.

The [#1083 sequence](https://github.com/DeandreT/frico/issues/1083#issuecomment-8159181084)
models two withheld events: the grabbed Up press and raw-only release after
ungrab. No grab or libinput filtering is measured here. Separately supply
an unmatched release directly to an idle member to test what the
[group forwards](https://gitlab.freedesktop.org/wlroots/wlroots/-/blob/d783533489e1f75d6886c2ab5c5960090ef268f8/types/wlr_keyboard_group.c#L70-114).
Require ordinary Up and Down pairs after both cases, empty member and group
key state and an empty hotkey map. Accept only a complete run with exit zero.
