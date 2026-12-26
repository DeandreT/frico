# Offline x86-64 Monado OpenXR client

`frico_xr_driver.reproduce_openxr_client` builds upstream `openxr_monado`
for Linux x86-64 with `XRT_FEATURE_CLIENT_WITHOUT_SERVICE`. It links the
OpenXR state tracker, IPC client and Vulkan client compositor. The CMake
null compositor option satisfies the runtime target dependency. The client
still needs a separate Monado service on `$XDG_RUNTIME_DIR/monado_comp_ipc`.

Use the two [pinned source archives](OPENVR_LIFECYCLE.md#1-upstream-public-foss-archives-licenses--verified-sha-256s)
for Monado (BSL-1.0) and Overpressure (upstream licensing applies). The only
package patch applied is `monado-vk-mutex-init-failure.patch`. The recipe
reads `PKGBUILD` as data. It leaves IPC sources and version checks unchanged.

For version metadata use a fresh, depth-one, single-branch, no-checkout clone
of the official [Monado v25.1.0 tag](https://gitlab.freedesktop.org/monado/monado/-/tags/v25.1.0)
with Git's files reference backend. The detached HEAD must be
`3b450e37b624f5edea366492ee2d267d673a35aa`, and the annotated tag object
must be `a9852583c64d4578b6245bf36e3f4c5543a2f3f8`. The helper checks the
raw object digests, natural `git describe` and generated `u_git_tag.c`.
An archive alone lacks the service's version identity.

Run from the Frico root with private, disjoint inputs, an empty work directory
and a new output file:

```bash
PYTHONPATH=xr/driver:system/src:src python3 -m frico_xr_driver.reproduce_openxr_client \
  --checkout "$MONADO_CLONE" --monado-tarball "$MONADO_ARCHIVE" \
  --overpressure-tarball "$OVERPRESSURE_ARCHIVE" \
  --work-dir "$WORK/build" --output "$WORK/libopenxr_monado.so"
```

The fixed Arch Linux toolchain uses `/usr`, bubblewrap, GCC 16.2.1,
binutils 2.47, glibc 2.44, CMake 4.5.2, Ninja 1.13.2, Python 3.14.10,
Git, patch, pkgconf, Eigen 5.0.1, libudev headers, Vulkan 1.4.370 headers
and loader, and glslang. The sandbox has no network. A different toolchain
can produce a different ELF; the recipe refuses mismatches before export.

The generated module exports `xrNegotiateLoaderRuntimeInterface`. A client
application needs its own x86-64 Khronos loader and a runtime JSON pointing
to this module. Provide `libvulkan.so.1`, `libstdc++.so.6` (GLIBCXX_3.4.31),
`libgcc_s.so.1`, `libm.so.6` (GLIBC_2.43), `libc.so.6` and their x86-64
dependencies. Loader negotiation alone does not verify service connectivity,
graphics, physical tracking or game compatibility.
