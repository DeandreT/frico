# Native keyboard receipt on Gamescope :0

**Hold before boot.** The client withholds every pair (exit 13 after
otherwise successful preflight). Only generated tests supply affirmative
global focus. There is no guest override.

This control asks whether an inert ARM64 Xlib window receives three pairs
from the compositor's emulated keyboard. It has no evdev reader, audio
client, UI automation or forwarding bridge. The **codes** for Up and Down
match Phoenix. Their origin here is libei. Keep [#999](https://github.com/DeandreT/frico/issues/999#issuecomment-8153932625)
and session libinput classification separate.

[#751](https://github.com/DeandreT/frico/issues/751#issuecomment-8139999212)
stopped at another viewable child on `:0`. Absolute motion there was never
attempted. Absolute and [relative](https://github.com/DeandreT/frico/issues/850#issuecomment-8145499553)
motion on `:1` failed despite XTEST submission. Leave every competing
window alone. Do not switch displays or retry with forced focus.

## Public prerequisites

The [project SDK](../../system/gamescope/manifests/pico4_gamescope_delta.json)
selects libei 1.5.0-1. The [guest version evidence](https://github.com/DeandreT/frico/issues/751#issuecomment-8140079770)
points to 1.4.1, Xwayland 24.1.9 and Gamescope `ea3579ed`; downstream
patches are unknown. Valve also publishes the [1.4.1-3 ARM64 client](https://holo-packages.steamos.cloud/archlinux-deckard-hotfixes/release/0.3.x/libei-1.4.1-3-aarch64.pkg.tar.zst).
Use the matching public headers and `libei.so.1`, Xlib and libc. Check the
guest loader and full dependency closure offline before any boot. Do not
replace runtime libraries or assume that an SDK identifies an installed image.

[Gamescope](https://github.com/ValveSoftware/gamescope/blob/ea3579ed/src/wlserver.cpp#L2197-L2224)
sets `LIBEI_SOCKET` for its children on successful initialization. The
observer is outside that process tree. Pass the exact `<GAMESCOPE_WAYLAND_DISPLAY>-ei`
basename from the user manager to `ei_setup_backend_socket`, relative to
the seat's `XDG_RUNTIME_DIR`. Require the notified Gamescope PID to own
that listener. No socket search, portal, secondary compositor or XTEST fallback.
[EIS keyboard events](https://github.com/ValveSoftware/gamescope/blob/ea3579ed/src/InputEmulation.cpp#L212-L218)
use [virtual keyboard focus](https://github.com/ValveSoftware/gamescope/blob/ea3579ed/src/wlserver.cpp#L2489-L2503).
They bypass the physical keyboard group's server-zero volume shortcut.

### Why local focus cannot authorize a pair

Gamescope [exports](https://github.com/ValveSoftware/gamescope/blob/ea3579ed/src/steamcompmgr.cpp#L4970-L5023)
`GAMESCOPE_FOCUSED_WINDOW` and `GAMESCOPE_FOCUS_DISPLAY` for the base
window. `GAMESCOPE_KEYBOARD_FOCUS_DISPLAY` defaults to the root server
even without a keyboard target. An overlay or override can take keyboard
focus, and [entering the selected surface](https://github.com/ValveSoftware/gamescope/blob/ea3579ed/src/steamcompmgr.cpp#L4748-L4861)
depends on its availability. Even agreement with X focus and a sole
viewable child cannot attest the active Wayland seat surface. The debug
dump describes selected windows and includes unrelated client information.
Do not collect it or use an input event to discover the destination.

## Generated controls and build

From `bringup/full`, run `bash test-seat-keyboard` with X11 and libei
development headers. It links only generated sender calls and event checks,
then runs the observer gates against fake processes, listeners and unit
records. It opens no display, device, bus or EIS endpoint.

For the ARM64 build, use the guest compiler and a complete public sysroot:

```bash
"$CC" --sysroot="$SYSROOT" -std=gnu11 -Wall -Wextra -Werror \
  -I"$SYSROOT/usr/include/libei-1.0" seat_keyboard.c -lX11 -lei -o seat-keyboard
```

## Proposed isolated comparison (requires verified global focus)

Use the [#751 seat](virtual-seat.md#isolate-pointer-motion-without-steam) with its six
client masks, paired serial gate, normal login, both X servers, 1280×800
headless output, read-only base and disposable overlay. Use `-nic none`,
only loopback, no radio fixture, no physical devices, no other input
generator and no host session sockets. Add `frico.keyboard=once` to the
guest command line. Install `seat-keyboard`, `observe-keyboard.sh` and
`seat-login-gate.sh` as `/usr/libexec/seat-keyboard`, `watch-seat` and
`seat-login-gate` respectively (0755). Use `ExecStart=/usr/libexec/watch-seat`
in `seat-journal.service` **instead of** the pointer observer.

Require matching identity at handback, `exit=0`, the complete event
record and ordinary shutdown. The observer brackets the active session,
notified compositor invocation, EIS listener and `:0` Xwayland PID, start
tick, cgroup and both filesystem and abstract X0 listeners. [wlroots](https://gitlab.freedesktop.org/wlroots/wlroots/-/blob/d783533489e1f75d6886c2ab5c5960090ef268f8/xwayland/server.c#L29-72)
passes both descriptors to Xwayland. Gamescope can retain them too.
The application retains one X connection.

1. Require a normal FocusIn and exact focus on the sole viewable root
   child. Reject held keys, modifiers, pointer buttons and keymap mismatches.
   Never request focus or grab input. Abort on observed focus changes,
   grab transitions or competing maps. Passive grabs cannot be enumerated
   by this control; a missing key alone cannot identify interception.
2. Require EIS connect, keyboard seat bind and a resumed keyboard. Log
   submission separately from receipt. Require positive global keyboard
   focus on the owned surface immediately before each pair. After one quiet second send `A`
   (30 → 38 → `a`), Raise (115 → 123 → `XF86AudioRaiseVolume`) and
   Lower (114 → 122 → `XF86AudioLowerVolume`), in order. Frame each edge.
3. For each pair require one press and release with matching window,
   X keycode and keysym, zero state and no XSendEvent flag within two
   seconds. Require a further full quiet second after each pair. Report
   guest monotonic milliseconds. Stop on the first missing or unexpected
   edge. Equality with a deadline is expired. A withheld pair is unmeasured.
   A submitted pair without a response establishes only missing receipt
   within the observation interval.

Exit 2–5 stops before EIS setup, 6–7 indicates setup or protocol failure,
8–10 a target or event mismatch, 11 a missing pair and 12 the overall
deadline. Connection and submission alone cannot establish delivery.
Even complete receipt says nothing about a Steam handler or sink volume.

`KEYBOARD preflight failed stage=…` identifies the last guest check before
client launch. `stage=x-client` marks the launch attempt; `X0` records come
from the application. On a focus timeout the application samples the tree
and focus once for diagnosis and still exits. `own_viewable` describes
visibility independently of placement. `competitors` counts all other
viewable root children; only the first contributes its X window class,
override-redirect flag and geometry. `-1` means enumeration was incomplete.
`focus=root/pointer` covers the root window and PointerRoot. A competitor
at timeout does not establish why focus was missing.
