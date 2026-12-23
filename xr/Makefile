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
OPENXR_INCLUDE_DIR ?= /usr/include/openxr
OPENVR_INCLUDE_DIR ?= /usr/include/openvr
OUT_DIR ?= build
GLIBC_TARGET ?= aarch64-linux-gnu.2.31
ANDROID_API ?= 29

CFLAGS_COMMON := -std=c11 -Wall -Wextra -Werror -Wpedantic -O2 -Isrc
CXXFLAGS_FIXTURE := -std=c++17 -Wall -Wextra -Werror -O2 -Ibridge
CORE_SRCS := src/frico_xr_probe.c src/frico_xr_json.c
LINUX_SRCS := $(CORE_SRCS) src/main_linux.c
ANDROID_SRCS := $(CORE_SRCS) android/frico_xr_android_jni.c

OPENXR_CFLAGS := $(shell pkg-config --cflags openxr 2>/dev/null || echo "-I$(dir $(OPENXR_INCLUDE_DIR))")
OPENXR_LIBS := $(shell pkg-config --libs openxr 2>/dev/null || echo "-lopenxr_loader")

ANDROID_NDK_CANDIDATE := $(firstword $(wildcard $(ANDROID_NDK_HOME)/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android$(ANDROID_API)-clang $(HOME)/Android/Sdk/ndk/*/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android$(ANDROID_API)-clang))
ANDROID_CC ?= $(ANDROID_NDK_CANDIDATE)

.PHONY: all linux linux-dlopen linux-arm64 android-arm64 openvr-fixture openvr-fixture-arm64 test clean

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
linux: | $(OUT_DIR)
	$(CC) $(CFLAGS_COMMON) $(OPENXR_CFLAGS) $(LINUX_SRCS) $(OPENXR_LIBS) -o "$(OUT_DIR)/frico-xr-probe"

# Native Linux OpenXR probe using Khronos indirect linking (dlopen libopenxr_loader.so.1)
linux-dlopen: | $(OUT_DIR)
	$(CC) $(CFLAGS_COMMON) -DFRICO_XR_DLOPEN_LOADER $(OPENXR_CFLAGS) $(LINUX_SRCS) -ldl -o "$(OUT_DIR)/frico-xr-probe-dlopen"

# Cross-compiled Linux ARM64 OpenXR probe targeting Steam Frame OS / Holo Core aarch64
linux-arm64: $(OUT_DIR)/oxr_inc/openxr
	$(ZIG) cc -target $(GLIBC_TARGET) $(CFLAGS_COMMON) -DFRICO_XR_DLOPEN_LOADER \
		-I"$(OUT_DIR)/oxr_inc" $(LINUX_SRCS) -ldl -o "$(OUT_DIR)/frico-xr-probe-aarch64"

# Supplementary Android arm64-v8a JNI library reusing the exact same C core for stock PICO OS
android-arm64: $(OUT_DIR)/oxr_inc/openxr
	@test -n "$(ANDROID_CC)" && test -x "$(ANDROID_CC)" || { echo "error: set ANDROID_NDK_HOME or ANDROID_CC for Android API $(ANDROID_API)" >&2; exit 1; }
	"$(ANDROID_CC)" -shared -fPIC $(CFLAGS_COMMON) -DXR_USE_PLATFORM_ANDROID -DFRICO_XR_DLOPEN_LOADER \
		-I"$(OUT_DIR)/oxr_inc" $(ANDROID_SRCS) -ldl -o "$(OUT_DIR)/libfrico_xr_probe.so"

# OFFLINE TEST FIXTURE ONLY: native Linux OpenVR 2.18+ contract fixture (not for production)
openvr-fixture: $(OUT_DIR)/ovr_inc/openvr
	$(CC) -std=c11 -Wall -Wextra -Werror -Wpedantic -O2 -fPIC -Ibridge -c \
		bridge/frico_pico4_contract.c -o "$(OUT_DIR)/frico_pico4_contract.o"
	$(CXX) $(CXXFLAGS_FIXTURE) -shared -fPIC -fvisibility=hidden -isystem "$(OUT_DIR)/ovr_inc" \
		bridge/frico_pico4_openvr_bridge.cpp "$(OUT_DIR)/frico_pico4_contract.o" \
		-lm -o "$(OUT_DIR)/libfrico_pico4_openvr_fixture.so"

# OFFLINE TEST FIXTURE ONLY: cross-compiled Linux ARM64 OpenVR 2.18+ contract fixture
openvr-fixture-arm64: $(OUT_DIR)/ovr_inc/openvr
	$(ZIG) cc -target $(GLIBC_TARGET) -std=c11 -Wall -Wextra -Werror -Wpedantic -O2 -fPIC -Ibridge -c \
		bridge/frico_pico4_contract.c -o "$(OUT_DIR)/frico_pico4_contract_arm64.o"
	$(ZIG) c++ -target $(GLIBC_TARGET) $(CXXFLAGS_FIXTURE) -shared -fPIC -fvisibility=hidden -isystem "$(OUT_DIR)/ovr_inc" \
		bridge/frico_pico4_openvr_bridge.cpp "$(OUT_DIR)/frico_pico4_contract_arm64.o" \
		-lm -o "$(OUT_DIR)/libfrico_pico4_openvr_fixture_arm64.so"

# Offline self-cleaning functional, OpenVR fixture, contract, ARM64, and Android compile suite
# Honors TMPDIR (defaults to /tmp).
test:
	@bash tests/run_tests.sh

clean:
	@rm -rf "$(OUT_DIR)"
