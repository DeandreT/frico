# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
#
# Lean build & test driver for Frico's userspace OpenXR capability probe
# and offline OpenVR 2.18+ contract fixture.
#
# Primary runtime stack for native Linux ARM64 on PICO 4: upstream released
# pico4-monado + pico4-session (+ optional pico4-basalt) from overpressure/packages.
# The OpenVR targets below build ONLY Frico's offline test fixture (not for production).

CC ?= gcc
CXX ?= g++
ZIG ?= zig
CARGO ?= cargo +nightly
RUSTC ?= rustc +nightly
PYTHON ?= python3
OPENXR_INCLUDE_DIR ?= /usr/include/openxr
OPENVR_INCLUDE_DIR ?= /usr/include/openvr
OUT_DIR ?= build
GLIBC_TARGET ?= aarch64-linux-gnu.2.31
ANDROID_API ?= 29
ARM64_RUSTFLAGS ?= -Zthreads=4 -C panic=abort -C link-self-contained=no
ANDROID_RUSTFLAGS ?= -Zthreads=4

CFLAGS_COMMON := -std=c11 -Wall -Wextra -Werror -Wpedantic -O2 -Isrc
CXXFLAGS_FIXTURE := -std=c++17 -Wall -Wextra -Werror -O2 -Ibridge
PROBE_MANIFEST := src/Cargo.toml
BRIDGE_MANIFEST := bridge/Cargo.toml
RUST_OUT := $(abspath $(OUT_DIR)/cargo)
BRIDGE_OUT := $(RUST_OUT)/bridge
BRIDGE_CARGO = RUSTUP_AUTO_INSTALL=0 $(CARGO) --config 'target."cfg(unix)".rustflags=["-Zthreads=4","-Crelocation-model=pic"]'
BRIDGE_OFFLINE = --offline --locked --manifest-path "$(BRIDGE_MANIFEST)" --target-dir "$(BRIDGE_OUT)"
BRIDGE_HOST_OBJ := $(abspath $(OUT_DIR)/frico_pico4_contract.o)
BRIDGE_ARM64_OBJ := $(abspath $(OUT_DIR)/frico_pico4_contract_arm64.o)
BRIDGE_EXPORTS := -Wl,--version-script=bridge/fixture_exports.map -Wl,--gc-sections -Wl,--no-undefined
PROBE_CARGO_ENV = RUSTUP_AUTO_INSTALL=0 OPENXR_BINDING_INCLUDE="$(abspath $(OUT_DIR)/oxr_inc)"
PROBE_BUILD = $(CARGO) build --offline --manifest-path "$(PROBE_MANIFEST)" --target-dir "$(RUST_OUT)" --release
ARM64_GNU := aarch64-unknown-linux-gnu
ARM64_MUSL := aarch64-unknown-linux-musl
ANDROID_TARGET := aarch64-linux-android
ARM64_LINK := $(abspath src/arm64-link.sh)

ANDROID_NDK_CANDIDATE := $(firstword $(wildcard $(ANDROID_NDK_HOME)/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android$(ANDROID_API)-clang $(HOME)/Android/Sdk/ndk/*/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android$(ANDROID_API)-clang))
ANDROID_CC ?= $(ANDROID_NDK_CANDIDATE)
ANDROID_NDK_SYSROOT ?= $(abspath $(dir $(ANDROID_CC))/../sysroot)

.PHONY: all linux linux-dlopen linux-arm64 android-arm64 test-arm64-openxr-abi openvr-fixture openvr-fixture-arm64 pico4-contract-arm64 test-pico4-contract test clean

all: linux

$(OUT_DIR):
	@mkdir -p "$(OUT_DIR)"

$(OUT_DIR)/oxr_inc/openxr: | $(OUT_DIR)
	@test -f "$(OPENXR_INCLUDE_DIR)/openxr.h" || { echo "error: missing $(OPENXR_INCLUDE_DIR)/openxr.h" >&2; exit 1; }
	@mkdir -p "$(OUT_DIR)/oxr_inc"
	@ln -sfn "$(OPENXR_INCLUDE_DIR)" "$(OUT_DIR)/oxr_inc/openxr"

$(OUT_DIR)/ovr_inc/openvr: | $(OUT_DIR)
	@test -f "$(OPENVR_INCLUDE_DIR)/openvr_driver.h" || { echo "error: missing $(OPENVR_INCLUDE_DIR)/openvr_driver.h" >&2; exit 1; }
	@mkdir -p "$(OUT_DIR)/ovr_inc"
	@ln -sfn "$(OPENVR_INCLUDE_DIR)" "$(OUT_DIR)/ovr_inc/openvr"

# Native Linux OpenXR probe directly linked against libopenxr_loader
linux: $(OUT_DIR)/oxr_inc/openxr
	$(PROBE_CARGO_ENV) $(CARGO) rustc --offline --manifest-path "$(PROBE_MANIFEST)" --target-dir "$(RUST_OUT)/direct" \
		--release --locked --bin frico-xr-probe --no-default-features --features linked-loader -- -Zon-broken-pipe=kill
	cp "$(RUST_OUT)/direct/release/frico-xr-probe" "$(OUT_DIR)/frico-xr-probe"

# Native Linux OpenXR probe using Khronos indirect linking (dlopen libopenxr_loader.so.1)
linux-dlopen: $(OUT_DIR)/oxr_inc/openxr
	$(PROBE_CARGO_ENV) $(CARGO) rustc --offline --manifest-path "$(PROBE_MANIFEST)" --target-dir "$(RUST_OUT)" \
		--release --locked --bin frico-xr-probe -- -Zon-broken-pipe=kill
	cp "$(RUST_OUT)/release/frico-xr-probe" "$(OUT_DIR)/frico-xr-probe-dlopen"

# Cross-compiled Linux ARM64 OpenXR probe targeting Steam Frame OS / Holo Core aarch64
linux-arm64: $(OUT_DIR)/oxr_inc/openxr
	sysroot="$$(RUSTUP_AUTO_INSTALL=0 $(RUSTC) --print sysroot)" && \
		$(PROBE_CARGO_ENV) ZIG="$(ZIG)" GLIBC_TARGET="$(GLIBC_TARGET)" \
		CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="$(ARM64_LINK)" \
		CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS="$(ARM64_RUSTFLAGS)" \
		bash src/gnu-build.sh "$$sysroot" "$(abspath src)" "$(RUST_OUT)" "$(ARM64_GNU)" $(CARGO)
	cp "$(RUST_OUT)/$(ARM64_GNU)/release/frico-xr-probe" "$(OUT_DIR)/frico-xr-probe-aarch64"

.PHONY: standalone-identity test-standalone-identity
test-standalone-identity: $(OUT_DIR)/oxr_inc/openxr
	$(PROBE_CARGO_ENV) $(CARGO) build --offline --locked --manifest-path "$(PROBE_MANIFEST)" \
		--target-dir "$(RUST_OUT)" --features identity --bin pico4-xr-identity --bin frico-xr-probe
	RUSTUP_AUTO_INSTALL=0 $(RUSTC) --edition 2024 -Zthreads=4 -Cpanic=abort --crate-type staticlib \
		tests/identity_socket.rs -o "$(OUT_DIR)/identity_socket.a"
	$(CC) $(CFLAGS_COMMON) -shared -fPIC -fvisibility=hidden -DFRICO_TEST_IPC -I"$(OUT_DIR)/oxr_inc" \
		tests/mock_openxr_runtime.c "$(OUT_DIR)/identity_socket.a" -o "$(OUT_DIR)/identity_mock.so"
	$(PYTHON) -B tests/standalone_identity.py "$(RUST_OUT)/debug/pico4-xr-identity" "$(OUT_DIR)/identity_mock.so" "$(RUST_OUT)/debug/frico-xr-probe"

standalone-identity: $(OUT_DIR)/oxr_inc/openxr
	sysroot="$$(RUSTUP_AUTO_INSTALL=0 $(RUSTC) --print sysroot)" && \
		$(PROBE_CARGO_ENV) ZIG="$(ZIG)" GLIBC_TARGET="$(GLIBC_TARGET)" FRICO_BUILD_IDENTITY=1 \
		CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="$(ARM64_LINK)" \
		CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUSTFLAGS="$(ARM64_RUSTFLAGS) -Cstrip=symbols --remap-path-prefix=$(CURDIR)=/frico/xr --remap-path-prefix=$$sysroot=/rust --remap-path-prefix=$(RUST_OUT)=/target" \
		bash src/gnu-build.sh "$$sysroot" "$(abspath src)" "$(RUST_OUT)" "$(ARM64_GNU)" $(CARGO)
	cp "$(RUST_OUT)/$(ARM64_GNU)/release/pico4-xr-identity" "$(OUT_DIR)/pico4-xr-identity"

# Supplementary Android arm64-v8a JNI library, with the shared Rust core.
android-arm64: $(OUT_DIR)/oxr_inc/openxr
	@test -n "$(ANDROID_CC)" && test -x "$(ANDROID_CC)" || { echo "error: set ANDROID_NDK_HOME or ANDROID_CC for Android API $(ANDROID_API)" >&2; exit 1; }
	$(PROBE_CARGO_ENV) ANDROID_NDK_SYSROOT="$(ANDROID_NDK_SYSROOT)" \
		CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="$(ANDROID_RUSTFLAGS)" \
		$(PROBE_BUILD) --locked --target $(ANDROID_TARGET) --lib
	"$(ANDROID_CC)" -shared -fPIC $(CFLAGS_COMMON) -I"$(OUT_DIR)/oxr_inc" \
		android/frico_xr_android_jni.c "$(RUST_OUT)/$(ANDROID_TARGET)/release/libxr_capability.a" \
		-Wl,--version-script=android/probe_exports.map -Wl,--no-undefined \
		-ldl -llog -lunwind -lm -o "$(OUT_DIR)/libfrico_xr_probe.so"

# Existing C harness calls the public ABI of the same Rust core under QEMU.
test-arm64-openxr-abi: $(OUT_DIR)/oxr_inc/openxr
	$(PROBE_CARGO_ENV) CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-Zthreads=4" \
		$(PROBE_BUILD) --locked --target $(ARM64_MUSL) --lib
	libdir="$$(RUSTUP_AUTO_INSTALL=0 $(RUSTC) --print target-libdir --target $(ARM64_MUSL))" && \
		$(ZIG) cc -target aarch64-linux-musl -static $(CFLAGS_COMMON) -I"$(OUT_DIR)/oxr_inc" \
		tests/mock_openxr_runtime.c tests/test_aarch64_harness.c \
		"$(RUST_OUT)/$(ARM64_MUSL)/release/libxr_capability.a" "$$libdir/self-contained/libunwind.a" \
		-o "$(OUT_DIR)/test_aarch64_harness"

# Cargo does not track the extra --emit output. Use a private output name per
# invocation and publish the object only after rustc has completed.
define build_bridge_object
	set -eu; tmp=$$(mktemp "$(1).XXXXXX"); trap 'rm -f -- "$$tmp"' 0; \
		$(BRIDGE_CARGO) rustc $(BRIDGE_OFFLINE) --release --lib $(2) -- --emit=obj="$$tmp"; \
		mv -- "$$tmp" "$(1)"
endef

# OFFLINE TEST FIXTURE ONLY: native Linux OpenVR 2.18+ contract fixture (not for production)
openvr-fixture: $(OUT_DIR)/ovr_inc/openvr
	$(call build_bridge_object,$(BRIDGE_HOST_OBJ))
	$(CXX) $(CXXFLAGS_FIXTURE) -shared -fPIC -fvisibility=hidden -isystem "$(OUT_DIR)/ovr_inc" \
		bridge/frico_pico4_openvr_bridge.cpp "$(BRIDGE_HOST_OBJ)" \
		$(BRIDGE_EXPORTS) -lm -o "$(OUT_DIR)/libfrico_pico4_openvr_fixture.so"

# Link the no_std PIC object rather than a Rust archive that bundles compiler
# builtins. Zig supplies the runtime for both the GNU fixture and musl harness.
pico4-contract-arm64: | $(OUT_DIR)
	$(call build_bridge_object,$(BRIDGE_ARM64_OBJ),--target $(ARM64_MUSL))

# OFFLINE TEST FIXTURE ONLY: cross-compiled Linux ARM64 OpenVR 2.18+ contract fixture
openvr-fixture-arm64: $(OUT_DIR)/ovr_inc/openvr pico4-contract-arm64
	$(ZIG) c++ -target $(GLIBC_TARGET) $(CXXFLAGS_FIXTURE) -shared -fPIC -fvisibility=hidden -isystem "$(OUT_DIR)/ovr_inc" \
		bridge/frico_pico4_openvr_bridge.cpp "$(BRIDGE_ARM64_OBJ)" \
		$(BRIDGE_EXPORTS) -lm -o "$(OUT_DIR)/libfrico_pico4_openvr_fixture_arm64.so"

test-pico4-contract:
	$(BRIDGE_CARGO) nextest run $(BRIDGE_OFFLINE)

# Offline self-cleaning functional, OpenVR fixture, contract, ARM64, and Android compile suite
# Honors TMPDIR (defaults to /tmp).
test:
	@PYTHON="$(PYTHON)" bash tests/run_tests.sh

clean:
	@rm -rf "$(OUT_DIR)"
