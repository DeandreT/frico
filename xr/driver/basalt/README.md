# Basalt VIT shutdown

Apply `stop-imu.patch` after the two [Overpressure package patches](https://github.com/overpressure/packages/blob/a78867170d00cbc4cfc6854eb6968813da10eaf3/phoenix/pico4-basalt/PKGBUILD).
It changes only `Tracker::Implementation::stop()`. As in the caller's
teardown sequence, stop sample producers before calling stop.

The image terminator can let a worker exit with a full IMU queue. Conversely,
a worker finishing an image can still need IMU input. Both queues must receive
their null terminator. The package helper first tries to enqueue it. If full,
it tries to remove the oldest sample and retries even if the consumer raced
ahead and emptied the queue. A consumer can free space between the two calls,
so the helper can still discard one pending sample during shutdown. With
producers stopped, no other writer competes for that space. A waiting oneTBB
pop reserves a head ticket and a successful push wakes it. Neither queue
capacity nor active input and output handling changes.

## Local ARM64 build

Use a disposable writable tree with the package's Basalt `df6e970` commit
and all seven submodules at the recipe revisions. Follow `prepare()` through
both patches, verifying their SHA-256 values and `pico4-vio.json` against the
recipe. Keep the original library and package staging tree separate.

For the Clang/LLD cross build, supply a private `sysroot/usr` with Frame
glibc 2.39 headers, startup and link files, GCC 15.1.1 ARM64 C++ headers,
CRT, libgcc and libstdc++, and the OpenCV 4.12.0-13, oneTBB 2022.3.0-2 and
fmt 12.1.0-1 headers, libraries and CMake files from the
[closure](../manifests/pico4_driver_monado_closure.json) and
[delta](../manifests/pico4_monado_basalt_delta.json). The toolchain uses
Zig's Linux API headers. `frame-link.patch` is specific to this library-only
build: GCC 15 includes C++17 filesystem and VIT needs only OpenCV core,
imgproc and features2d. The latter also links flann, already in the runtime.

From the prepared Basalt root, with `repair` pointing to this directory:

```bash
patch --fuzz=0 -p1 < "$repair/stop-imu.patch"
patch --fuzz=0 -p1 < "$repair/frame-link.patch"
bash "$repair/build.sh" sysroot
readelf -hdW build/libbasalt.so.2.0.1
```

The private `build/scalar/libm.so` link selects Frame's real `libm.so.6`
ahead of the optional vector math linker script. Keep `-z defs`; stop if
vector symbols are needed. Require AArch64, SONAME `libbasalt.so.2`, eager
binding and dependencies supplied by the existing runtime.

## Direct library regression

In a private `runtime/` stage use the 23 regular files and SONAME links from
the [VIT fixture](../BASALT_VIT.md), verified against the
[manifest](../manifests/pico4_basalt_vit.json). Make the copied loader
executable and place the verified tuning there as `vio.json`. The candidate
replaces only the test stage's library. Do not change the stock manifest.

```bash
root=$PWD/sysroot
cxx=$root/usr/include/c++/15.1.1
clang++ --target=aarch64-linux-gnu --sysroot="$root" \
  --gcc-install-dir="$root/usr/lib/gcc/aarch64-unknown-linux-gnu/15.1.1" \
  -nostdinc++ -isystem "$cxx" -isystem "$cxx/aarch64-unknown-linux-gnu" \
  -idirafter /usr/lib/zig/libc/include/aarch64-linux-any \
  -idirafter /usr/lib/zig/libc/include/any-linux-any \
  -std=c++17 -O2 -Ithirdparty/vit -fuse-ld=lld \
  -L"$PWD/build/scalar" -L"$root/usr/lib" -Wl,-z,defs,-z,now \
  "$repair/stop_test.cpp" "$PWD/build/libbasalt.so.2.0.1" -o runtime/stop_test
cp build/libbasalt.so.2.0.1 runtime/libbasalt.so.2
```

Run in the same isolated user-mode environment with only this runtime
mounted read-only at `/arm` and QEMU at `/emu`:

```bash
export PICO4_BASALT_VIO_CONFIG=/arm/vio.json
for case in empty 300 301 motion; do
  timeout 35 /emu -E LD_BIND_NOW=1 -cpu cortex-a76 \
    /arm/ld-linux-aarch64.so.1 --library-path /arm /arm/stop_test "$case" || exit 1
done
```

Require zero exit and both return markers per process. The empty case
exercises a waiting consumer. With no images, one initial IMU pop leaves
299 or 300 pending samples if initialization has run; occupancy is inferred.
The stereo case checks 12 timestamped poses and translation before stopping.
The five-second alarm bounds only test teardown.
