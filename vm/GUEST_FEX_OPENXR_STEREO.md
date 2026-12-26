# Translated OpenXR stereo submission

This opt-in guest uses the four private directories, signed packages,
matching verifier and runtime from [FEX OpenXR](GUEST_FEX_OPENXR.md).
It also needs the offline [stereo-frame](../xr/driver/stereo-frame/Cargo.toml)
Cargo cache, libclang and Khronos OpenXR 1.1.60 and Vulkan 1.4.370 headers
under `/usr/include`. The `fex-stereo` feature enables inspection points
only in this two-frame client. Do not run the resulting ELF on the host.

From `vm/`, check the protocol without starting a VM:

```sh
python3 -B -m unittest discover -s tests -p test_guest_fex_openxr_stereo.py
```

For an authorized integrated exercise, use the invocation in
[FEX OpenXR](GUEST_FEX_OPENXR.md) with the import changed to
`from frico_vm.guest_fex_openxr_stereo import smoke`.

The same unprivileged application first runs without a discoverable guest
Vulkan thunk. The OpenXR loader must open, Vulkan loading must fail cleanly
and the service must retain its socket and Lavapipe mappings. A private
search-path link then exposes the pinned thunk for the graphics run.

The native observer records both processes' shared mappings before either
swapchain, after each swapchain and after the first successful submission.
Each eye must add as many distinct common backing objects as enumerated
images. Their device, inode and extent must agree, cover the full image
and persist through the first submission. Existing mappings on either
side, including the shared IPC object, cannot qualify. This observes
shared storage across the pinned FD transport; it does not trace individual
descriptor transfers or assign inodes to individual image indices.

Both submitted frames must pass complete, synchronized, distinct per-eye
readback and two-view projection checks. The null compositor cannot prove
server-side pixel consumption, display output or physical headset behavior.
