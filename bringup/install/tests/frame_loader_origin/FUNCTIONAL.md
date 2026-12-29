# Public ARM64 Vulkan discovery

This opt-in companion to [the generated DSO trial](LINKED.md) uses the
[public control setup](https://github.com/DeandreT/frico/blob/6ce8e9c6fa1773d523bfe6fe26bf3929a0236959/bringup/steam-play/native-wsi/DISPLAYLESS.md#public-controls).
Verify the original archives first. In the same disposable directory as
that control, set `src` to the absolute path of this directory and run:

```sh
zig cc -target aarch64-linux-gnu.2.36 -idirafter /usr/include \
  -Wall -Wextra -Werror -O2 "$src/functional.c" -ldl -o functional
python3.15 -B "$src/test_functional.py"
python3.15 -B "$src/functional.py"
```

Use the original Frame SONAME link and real file, the original Gamescope
implicit JSON and layer library, and the ARM64 SteamRT4 platform files.
When staging only selected members, include `libdl.so.2` for the original
control as well as the platform linker, libc and Vulkan loader.
As in the public control, the runner recreates the platform SONAME link
in temporary storage. The public linker search path deliberately selects
each provider. The probe calls `dlopen("libvulkan.so.1", RTLD_NOW)`.
The expected alias argument only checks glibc's selected name.

The runner verifies full file SHA-256 before launch and supplies those
reference bytes on stdin. `dladdr1` must associate both exact symbol
addresses and names with the handle's `RTLD_DI_LINKMAP`. After layer
enumeration, while that handle is open, the probe compares the entire
reopened file, then checks the loaded program headers with
`RTLD_DI_PHDR`. Both functions must be inside the single readable,
nonwritable executable `PT_LOAD`. Compare that whole file-backed range
at load bias plus `p_vaddr` with the reference starting at `p_offset`.

The approved objects have relocations outside that range. Frame uses
offset `0x39368`, virtual address `0x49368`, size `0x50c98`; SteamRT4
uses `0`, `0`, `0x8d744`. The exact pins and layouts are paired. Other
builds, unsupported layouts and partial evidence remain unqualified.
This comparison excludes writable state, padding beyond `p_filesz` and
physical backing identity.

The public policy check pins the unmodified JSON and layer library and
requires discovery of that sole implicit manifest without a reported
Gamescope insertion. Require exactly one listed match, the acknowledgment,
successful `dlclose` and zero exit separately. Only enumeration is called;
`vkCreateInstance` is resolved but never invoked.

## Integration boundary

The [held observer](https://github.com/DeandreT/frico/blob/6ce8e9c6fa1773d523bfe6fe26bf3929a0236959/bringup/steam-play/native-wsi/displayless.py#L104-L157)
stops on mapping disagreement. Its later origin check cannot supply an
independent functional result on that path. For an installed diagnostic,
take the handle and segment observations in the existing discovery child
before its held acknowledgment, with an independently pinned reference
and the ordinary unforced entry. Relay separate bounded results on a
dedicated diagnostic channel. Keep the existing mapping decision, host
alias, numbered manifest rewrite, policy, listing and lifecycle checks
intact. Public search paths and original JSON cannot establish those
installed conditions. This fixture makes no WSI, presentation or FEX claim.
