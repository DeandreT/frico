# Reproducing the opt-in ARM64 Vulkan host

This is a source recipe for one controlled FEX release. An operator supplies
the signed public metadata, source archives and toolchain inputs. The files
here include offline helpers, public package coordinates, compiler arguments
and the wrapper ordering lock. Keep the original licenses and notices with all external inputs
and outputs. Review redistribution separately.

## Authenticate inputs offline

Use an independently trusted signature verifier. Require the specified full
signer fingerprints, archive identities and SHA-256 digests. Stop on a missing,
expired under local trust policy, substituted or ambiguous record.

* Launchpad `~fex-emu/+archive/ubuntu/fex`, Noble, `fex-emu-armv8.2`
  `2612.1-1~n`, source publication `19031561`, ARM64 build `34106313`.
  Require PPA signer `EDB98BFE8A2310DC9C4A376E76DBFEBEA206F5AC`.
  Under `https://ppa.launchpadcontent.net/fex-emu/fex/ubuntu/` verify the
  historical `dists/noble/InRelease` against the trusted key, then its
  `main/source/Sources.gz` and `main/binary-arm64/Packages.gz` hashes.
  Historical release SHA-256:
  `a086ed1977f92792bbc235691c614026fdc8637e46a4545b272ecf1d5ad9ef7b`.
  A rolling index may no longer contain this release. Require authenticated
  historical copies if unavailable. Verify the source stanza, `.dsc` and
  both archives under `pool/main/f/fex-emu-armv8.2/`:
  * `fex-emu-armv8.2_2612.1-1~n.dsc`:
    `287c4d598bd70bd2a8b8002b767daee60b6382ec7001c40ec3fd2709d56fa56b`
  * `fex-emu-armv8.2_2612.1.orig.tar.gz`:
    `f8780234df70fb090c8389d8ca4179d130997689d5956402d7bc216e356a00e3`
  * `fex-emu-armv8.2_2612.1-1~n.debian.tar.xz`:
    `bcaa6c8a717b2aa8d5d754b9b538dc473ed5f7fca2e08ca3c0b3433ce9da0440`
* Ubuntu snapshot `https://snapshot.ubuntu.com/ubuntu/20261211T060000Z/`,
  signer `F6ECB3762474EDA9D21B7022871920D1991BC93C`. Supply each suite's
  signed `dists/<suite>/InRelease`, the indexed `dists/<suite>/<index>`
  and every `<filename>` in `noble.lock`. Match every signed index hash,
  package name, architecture, version, filename, length and SHA-256.
  Require 182 distinct payloads, 319984466 bytes, lock SHA-256
  `941e25a61f6b60a03f8286559e52ff2b5f22773431e6524e34410c2a664f21d3`.
* Supply a trusted Linux AMD64 isolation runner with user/mount/network
  namespaces, CPU affinity and read-only mounts, plus independent digest
  and ELF inspection tools. Use a fresh private workspace. Do not install
  packages, run maintainer scripts, initialize submodules, execute target
  code or use a host SDK.

## Build the controlled reference first

Use the upstream archive for source. The Debian packaging describes the
release; these are direct compiler invocations, without distribution
packaging. Extract only bounded regular files and validated in-tree links.
Reject traversal, special files, escaping links and conflicting payloads.
Use the archive's `ThunkLibs`, `Source`, `FEXCore/include`, `External/fmt`
and `External/Vulkan-Headers` trees. Preserve relative names and LF bytes.
Require original `ThunkLibs/libvulkan/Host.cpp` size 179115 and SHA-256
`0fd2a8704708c82b7562ad166bd549c734ac29d79e69d3ed25979b494813c009`.

Use separate `x86-tools` (140 packages) and `arm64-sysroot` (42 packages)
roots. Unpack the development headers, tools and libraries from package
data, preserving the merged `/usr` layout, resolving library links within
their own root. Do not follow absolute package links onto the build host.
The following are **virtual mount names**:

* Mount the tools' `usr` at `/usr`, target `usr` at `/arm/usr`, source
  at `/src`; provide `/lib -> usr/lib`, `/lib64 -> usr/lib64` and
  `/arm/lib -> usr/lib`. Expose the tools' `usr/x86_64-linux-gnu/include`
  at `/guest/usr/include` and `usr/lib/gcc-cross/x86_64-linux-gnu` at
  `/guest/usr/lib/gcc/x86_64-linux-gnu`. Expose target `usr/include/X11`
  and `usr/include/xcb` under `/platform` with their original basenames.
* After those mounts, hide `/usr/x86_64-linux-gnu` behind an empty directory.
  For interface generation and ARM64 compilation also hide `/usr/include`.
  Keep inputs read-only, working directory `/work` writable, `/tmp` private,
  no network, no ambient capabilities or inherited build environment.
  Set only `PATH=/usr/bin`, `LC_ALL=C`, `HOME=/empty`, `TMPDIR=/tmp`,
  `SOURCE_DATE_EPOCH=1796973496`. Use two CPUs.
* `commands.json` SHA-256
  `a370de945b9a1380f7b4673b3ada794f1d76ebbf06bb6d20038b30f207949372`
  gives argv vectors. Execute each array directly in order within its group,
  stopping at any failure. Group order is **native, interfaces, arm64**.
  Use Clang 17.0.6, LLVM/Clang tooling and LLD 18.1.3, GCC 13 header
  views, bundled fmt 12.2.1 and Vulkan-Headers 362.

1. `native`: build the unmodified generator and its fmt dependencies.
   Require generator SHA-256
   `ed51bf548772924402f24dc849ce64a1eaf2e97ec53dfc2c498e374642dc7add`.
2. `interfaces`: make that generator available read-only as `/thunkgen`.
   Require `thunkgen_guest_libvulkan.inl`
   `f18075deef590bf1c7b130df511a876915a2acdf5d9ddf716a3ca0479648a8ce`
   and require the final `thunkgen_host_libvulkan.inl`
   `21f3c744e1426d9fad4762e8963ecd31941798bcacd9116c176d8eb185927034`.
   The host interface command emits a staging file. Its wrapper order can
   vary. Keep both freshly generated files read-only. Require the guest
   digest above and use the following offline step for the host. The
   compiler must receive the exact host digest above.

   Use trusted Linux Python 3.11+ outside the compiler namespace. Use
   absolute, direct paths to single-link, non-executable regular inputs.
   Use a new output name in an existing private directory. In the example,
   `RECIPE` is the reviewed source directory, `GENERATED` the staging
   directory, and `READY` an empty, separate private directory.

   ```sh
   python3 -IBS "$RECIPE/host_order.py" order \
     "$GENERATED/thunkgen_host_libvulkan.inl" "$RECIPE/host-order.lock" \
     "$READY/thunkgen_host_libvulkan.inl"
   ```

   Check exit status and independently verify the output length (2,120,383
   bytes) and full pinned SHA-256 before mounting it. In a fresh writable
   `/work` bind this result and the verified guest file read-only under
   their original basenames. Keep both bindings for each ARM64 build.
   Do not mount the unordered staging header in either build. Stop on any
   discrepancy. Never rewrite the staged inputs or use a partial output.

3. `arm64`: compile and link the unchanged host. Seal the result separately:
   1055360 bytes, build ID `808169b67f899667`, SHA-256
   `9053243c95b959f206e7d9051daaf5a7f6add79ed02f70d19f942ce4338c759d`.

## Apply one transformation in a separate source view

`host_source.py` is a standalone Python 3 source transformer and verifier.
After authenticating the upstream archive, supply the original file and
a separate destination named `Host.cpp` in an existing, trusted directory.
`python3 -IB host_source.py apply ORIGINAL/Host.cpp DERIVED/Host.cpp`
creates an exclusive new file and verifies it. Replace `apply` with
`verify` for a read-only byte comparison. Supply the two paths directly,
without symlinks. The tool never fetches, compiles or runs the source.
The portable unit consists of this document, `host_source.py`,
`host_order.py`, `host-order.lock`, `noble.lock` and `commands.json`.

## Host wrapper order

Obtain the helper and lock with the same authenticated source
revision. Require `host-order.lock` SHA-256
`17368dc4e2622a6c9af313a19797edde9abfdde4ede971ecb606cce3e3a18f98`.
The companion has no external Python dependencies.

The lock contains 620 ASCII lines of three decimal digits and LF (2,480
bytes). In reference order each number gives the zero-based position of
that complete wrapper block in unsigned bytewise lexicographic order of
all 620 blocks. Each integer 000 through 619 appears exactly once. The
lock contains no type names, code or file paths.

Only the first 652,620 bytes may be reordered. The helper groups 3,570
complete LF declarations into contiguous runs by the first recognized
layout type in each declaration head. It checks the sorted ledger of
type, raw length and SHA-256 for all 620 distinct runs. The remaining
1,467,763 bytes are checked as four consecutive pinned spans and retained
verbatim. All output bytes come from the new input. Matching the ledger
alone cannot authorize a header: the complete ordered file must have the
original published digest before any output is created.

### One-time lock provenance

Only an authorized custodian of the exact pinned reference may derive a
lock. Independently check the reference size and SHA-256 above. With a
read-only `REFERENCE` and a new `LOCK` path, run offline:

```sh
python3 -IBS "$RECIPE/host_order.py" derive "$REFERENCE" "$LOCK"
python3 -IBS "$RECIPE/host_order.py" verify "$REFERENCE" "$LOCK"
```

Verification computes each rank by counting strictly smaller raw blocks,
independently of the derivation's sort index, then requires an exact
reference round trip. A second reviewer should independently delimit the
blocks, check each rank and reconstruct the reference in memory using
those ranks. Compare all bytes and the published digest. Record the
reference, helper and lock digests, byte counts and review provenance
before integrating the lock. Retain the reference under its original
custody. Only the reviewed ranks are needed for subsequent builds.

## Verify the source transformation

Enforce the original file identity above before using these one-based
line positions. Preserve every other byte. On line 154 insert the ASCII
text ` = VK_NULL_HANDLE` immediately before the semicolon. Replace line
156 with three LF-terminated lines: two spaces followed by
`if (ret == VK_SUCCESS) {`, then two additional spaces prefixed to the
original line 156, then two spaces followed by `}`. The native call and
result return stay untouched. This avoids reading and exporting an invalid
instance when native creation fails.

Require `Host.cpp` SHA-256
`d411968d5744cd7c757df8e908a72613c3fe3593e8be4dac0507ec42237733db`.
Reuse both verified interface headers in a fresh `/work` and repeat only
`arm64` with the identical toolchain and virtual paths. The sole candidate
is 1055424 bytes, build ID `6cc1295cd8327ba6`, SHA-256
`573cb146a12cd83f5c9d05848aeda5034e85d6cf218914b39a41a73fd6ba68af`.
Any mismatch requires separate review. Never repin automatically.

## Qualification boundaries

Check both outputs independently: AArch64 ELF64 little-endian DYN,
SONAME `libvulkan-host.so`, export `fexthunks_exports_libvulkan`, weak
FEX trampoline import, no interpreter or RPATH/RUNPATH, nonexecuting
stack, RELRO, and NEEDED `libstdc++.so.6`, `libm.so.6`, `libgcc_s.so.1`,
`libc.so.6`. Compare all 786 packed layouts, 1567 ordered dispatch records
and 1557 dynamic symbol records including null, bindings, versions and
visibility. Verify failure leaves the output untouched and returns the
native result in both the implementation and unpacker.

The signed distribution host has digest
`92c2d8f1e7ba878e48fc7c5122cdf54c60896039a58ac97d353eaf64273a3aa3`.
The controlled reference differs, including surface handling outside the
offscreen workload. Preserve stock defaults. For a separately authorized
opt-in image authenticate the complete stock inventory first, preserve
the stock x86 guest thunk, and replace only the approved ARM64 member
before serialization. A rebuilt candidate needs its own readback and
runtime qualification. This recipe confers no deployment approval.
