# Native Vulkan requirements after startup

Use the [first DISPLAY image fixture](../FRAME_KMS.md#localize-the-first-display-present)
with the original `--trace-first` Lavapipe, CV-excluded root, #472 driver,
idle sensor transport, SLAM off, package defaults and false motion control.
Keep `frame-prestop`, `frame-late` and `frame-first`. The sole opt-in is
the executable `board/run/vrreq` in a fresh private `pico-trace` input tree.
The packer adds the Python observer. Keep private inputs and serial logs local.

## Public controls and build

Use the Valve [C++ header](https://github.com/ValveSoftware/openvr/blob/ff87f683f41fe26cc9353dd9d9d7028357fd8e1a/headers/openvr.h)
in an otherwise empty absolute `$sdk`. Expose the installed Vulkan headers
alone to the cross compiler. From the checkout with private `$work`:

```bash
tests=xr/driver/tests
echo "1ccad364c9dee0bcdb5d3a0bd5eb99858293880e07053abfbfc0181a587a0ce4  $sdk/openvr.h" | sha256sum -c -
ln -s /usr/include/vulkan /usr/include/vk_video "$sdk/"
flags=(-std=c++17 -fno-exceptions -fno-rtti -Wall -Wextra -Werror -O2 -isystem "$sdk")
clang++ "${flags[@]}" "$tests/frame_requirements_control.cpp" -o "$work/control"
"$work/control" >"$work/generated"
python3 -B "$tests/test_frame_requirements.py" "$work/generated"
(cd "$tests" && python3 -B -m unittest test_frame_requirements)
zig c++ -target aarch64-linux-gnu.2.39 -nostdlib++ "${flags[@]}" \
    "$tests/frame_requirements.cpp" -ldl -o "$work/vrreq"
```

The control supplies generated responses in memory. Its `REQ` lines are
synthetic. Only the ARM64 `vrreq` belongs in a guest, mode 0755. Verify
its digest across packing and check the selected runtime, driver and ICD
against the approved inputs. Keep the original guest launch and deadlines.

## Reading one observation

The [UMU helper](https://github.com/Open-Wine-Components/umu-proton/blob/3240600a809a8cac7c3ffc90f883f977c4eec75d/vrclient_x64/unixlib.cpp#L181-L265)
uses client core directly. This native process uses the stock OpenVR loader
and `VR_InitInternal2` with Background and null startup info. Its first
generic lookup is the unprefixed C++ `IVRCompositor_028`. It uses its own
application name. It does not request a system interface, translate device
extensions, create a logical device, submit images or write registry data.

Only startup exit 0 with a matching compositor startup log and live original
pair permits dispatch. The guest checks the server's mapped driver and the
client checks its executable, loader and `vrclient.so`. Require the original
server and compositor again after client exit, one compositor launch and
both connect successes in the matching fresh client log. `REQ-CLIENT
connections` lists success messages in observed order. `none` means the
matched log contains no such message; `unknown` means the log was unavailable
or could not be attributed. Read the server's client-specific startup request
count and `REQ-PAIR detached` independently, including after a timeout.
A request alone cannot prove another launch. A logged connection can survive
in the evidence after the compositor exits. Missing logs or identity evidence
leave attribution unqualified. Sampling cannot exclude every intervening change.

`REQ` carries guest monotonic nanoseconds, operation, value, device ordinal
and sequence. Zero denotes the instance. For the interface return, value
is the OpenVR error and the next field indicates a non-null pointer.
An enter marker without a return locates the last attempted operation;
it cannot prove entry into a library or a deadlock. The supervisor kills
only a stuck client at window second 14, reserving the last second for
reaping. A cutoff, signal or absent shutdown return cannot qualify clean
client exit. The remaining wait ends at the original 15-second boundary.

The Vulkan 1.1 instance request follows UMU's `parse_extensions`: each
literal space in a nonempty string starts another field. Preserve duplicates,
leading, repeated and trailing empty fields. `empty-field` reports the
zero-based position; Vulkan receives the empty string. `create-return`
records the actual `VkResult` even on failure. There is no normalized retry.
An empty string gives zero names. The probe rejects malformed or oversized
responses (65,536 bytes, 256 fields, Vulkan name limits and `VK_` identifiers)
before creation and makes no equivalence claim for rejected input.

Only enumerated devices with API version at least 1.1 receive device
queries. Read each
`required` list alongside its device's `unadvertised-index` records
(zero-based within that list). Missing advertised names remain visible
even when the query succeeds. An empty terminated list differs from a
zero-length error. Failed enumeration, malformed lists, missing Lavapipe
mapping or no eligible device prevent a complete result. No adapter IDs
or device handles are needed.

Read the client result separately from `REQ-SERVER`, the original child
samples and reaps, idle and graceful exit messages, conditional shutdown
and first-image report. Idle termination can explain a skipped shutdown;
it cannot satisfy the original live-window and shutdown gates. Inspect
partial calls even if the host rejects the guest. This measures a native
software prerequisite only. It cannot qualify Proton, Turnip or gameplay.
