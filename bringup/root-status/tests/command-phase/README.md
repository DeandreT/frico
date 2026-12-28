# Frame user command attribution

Run `python3 -IB /absolute/path/to/run.py` unprivileged from a private
mode 0700 directory under local guest admission. Use the read-only Frame
`rootfs-A` and Debian ARM64 kernel from the
[repair fixture](../../../steam-repair/tests/README.md) with the
[virtual seat](../../../full/virtual-seat.md) static ARM64 `busybox`
(`1:1.37.0-6+b9`). Pins cover extracted inputs. Name the pinned
kernel `Image`. Supply only its required `.ko.xz` files in dependency
order, named `003.ko.xz`, `004.ko.xz`, etc. Use the first occurrence of
each `insmod` path from `modprobe --show-depends` against that kernel's
module tree for `virtio_pci`, `virtio_blk`, `btrfs`, `overlay`, `autofs4`
and `binfmt_misc`, in that order. Never run the guest programs on the host.

The only disk is read-only. The overlay and empty home live in RAM.
The fixture starts the ordinary user manager without logging in. A
synthetic service holds each command at a socket barrier after `exec`.
The checker compares kernel peer credentials, command-local clock
samples and invocation identity with the manager's typed command records.
The test controller alone requests service changes.

The observer connects directly to the private user manager socket,
verifies its peer against the system manager's reported user manager
PID and uses the installed libsystemd with auto-start disabled. It reads
only the four command properties and brackets them with `InvocationID`.
Treat mismatched generations, missing or ambiguous commands, incomplete
bounds and unavailable transport as unknown. A method timeout alone
does not bound authentication. The parent limits each child independently.

Require all phase checks and `done`. Durations include child startup and
decoding. The barriers deliberately stabilize the sampled phases. This
does not measure how often a periodic probe catches a real restart, prove
client log attribution or establish a physical response budget.

## Generated client responses

From the repository root run
`python3 -B -m unittest discover -s bringup/root-status/tests/command-phase -p test_client_phase.py`.
This separate host test feeds generated `vrclient_vrstartup.txt` segments
and typed command records to `client_phase.classify`. It assumes a successful
selector `exec` preserves the command PID. The file has no boot or invocation
field: the caller must independently establish fresh, complete coverage of
one bracketed generation. A zeroed stop slot carries no shutdown evidence.

The proof requires known English UTC timestamps and continuous bounds on
realtime minus monotonic over the whole interval. It expands each timestamp
by one unit of its displayed precision on either side before checking both
command clocks. It returns only phase and response labels in file order, or
unknown. It cannot authenticate user text, establish the deployed timezone
or command forms, or measure how long records survive restart.

## Selector request controls

From the repository root on a Linux host with libsystemd, run
`python3 -B -m unittest discover -s bringup/root-status/tests/command-phase -p test_selector.py`.
The fake bus checks the actual property request arguments. Both invocation
reads and both command properties must address the same SteamVR unit.
`selector.capture` is the explicit capture argument to `guest.read` for
that observation. The default fixture still reads all four synthetic phases.
The slot controls separately check the packaged selector forms, uniqueness
and failure policy. These tests neither contact a manager nor establish that
a natural command record was retained.

## Startup-client file order

Run `python3 -B -m unittest discover -s bringup/root-status/tests/command-phase`
from the repository root. `client_order.order` accepts one bounded startup-client
file from a fresh home and up to two independently witnessed native commands
from the same boot. The caller must verify the executable, process lifetime,
unit, invocation and typed selector slot, and supply file stability and event
coverage. A PID from a header alone cannot establish a witness.

File totals include recognized responses outside accepted segments. A malformed
record breaks attribution until a new supported header. Empty separators are
counted. Duplicate identities, an incomplete tail, unstable source or lost
events prevent affected joins. Counts saturate at 255. The result preserves
response order within each accepted segment without exposing header contents
or converting client timestamps. It cannot establish elapsed time or causality.
