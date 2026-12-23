# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
#
# Lean build & offline verification driver for Frico's native Linux PICO 4
# graphics & direct-display readiness tool (`frico-gfx-check`).
#
# Primary target: Linux ARM64 (Steam Frame OS / Holo Core aarch64) on PICO 4
# (Adreno 650 + Mesa Turnip + drm/msm bonded dual Sharp LS026B3SA panels).
# Local host build: Linux x86_64 for offline lavapipe/fixture verification.

CC ?= gcc
ZIG ?= zig
PYTHON ?= python3
VULKAN_INCLUDE_DIR ?= /usr/include/vulkan
VK_VIDEO_INCLUDE_DIR ?= /usr/include/vk_video
OUT_DIR ?= build
GLIBC_TARGET ?= aarch64-linux-gnu.2.31

CFLAGS_COMMON := -std=c11 -Wall -Wextra -Werror -Wpedantic -O2 -Isrc
CORE_SRCS := src/frico_gfx_policy.c src/frico_gfx_display.c src/frico_gfx_vulkan.c src/frico_gfx_json.c src/main.c

.PHONY: all linux linux-dlopen linux-arm64 shaders test test-arm64-guest clean

all: linux-dlopen

$(OUT_DIR):
	@mkdir -p "$(OUT_DIR)"

$(OUT_DIR)/vk_inc/vulkan: | $(OUT_DIR)
	@test -f "$(VULKAN_INCLUDE_DIR)/vulkan.h" || { echo "error: missing $(VULKAN_INCLUDE_DIR)/vulkan.h" >&2; exit 1; }
	@mkdir -p "$(OUT_DIR)/vk_inc"
	@ln -sfn "$(VULKAN_INCLUDE_DIR)" "$(OUT_DIR)/vk_inc/vulkan"
	@if [ -d "$(VK_VIDEO_INCLUDE_DIR)" ]; then ln -sfn "$(VK_VIDEO_INCLUDE_DIR)" "$(OUT_DIR)/vk_inc/vk_video"; fi

# Regenerate & spirv-val check embedded SPIR-V header from MIT GLSL sources
shaders:
	$(PYTHON) tools/gen_shader_header.py \
		--vert shaders/stereo_eye.vert \
		--frag shaders/stereo_eye.frag \
		--out src/frico_stereo_shaders.h

# Native Linux binary directly linked against libvulkan (Khronos Vulkan loader)
linux: $(OUT_DIR)/vk_inc/vulkan
	$(CC) $(CFLAGS_COMMON) -I"$(OUT_DIR)/vk_inc" $(CORE_SRCS) -lvulkan -ldl -o "$(OUT_DIR)/frico-gfx-check"

# Native Linux binary dynamically loading libvulkan.so.1 via dlopen
linux-dlopen: $(OUT_DIR)/vk_inc/vulkan
	$(CC) $(CFLAGS_COMMON) -DFRICO_GFX_DLOPEN_VULKAN -I"$(OUT_DIR)/vk_inc" $(CORE_SRCS) -ldl -o "$(OUT_DIR)/frico-gfx-check-dlopen"

# Cross-compiled Linux ARM64 binary targeting Steam Frame OS / Holo Core aarch64
linux-arm64: $(OUT_DIR)/vk_inc/vulkan
	$(ZIG) cc -target $(GLIBC_TARGET) $(CFLAGS_COMMON) -DFRICO_GFX_DLOPEN_VULKAN \
		-I"$(OUT_DIR)/vk_inc" $(CORE_SRCS) -ldl -o "$(OUT_DIR)/frico-gfx-check-aarch64"

# Self-cleaning offline test suite (host Mesa lavapipe isolated + negative regressions + ARM64 harness)
test:
	@bash tests/run_tests.sh

# Optional offline guest verification (pass GUEST_INPUTS_DIR=/path/to/staged-pins; GUEST_PROFILE=turnip|lavapipe|all)
GUEST_PROFILE ?= all
test-arm64-guest:
	@if [ -z "$(GUEST_INPUTS_DIR)" ]; then \
		echo "usage: make test-arm64-guest GUEST_INPUTS_DIR=/path/to/pinned-pkgs [GUEST_PROFILE=all|turnip|lavapipe]" >&2; \
		echo "hint: stage pins first with: $(PYTHON) tools/run_arm64_guest_lavapipe.py --fetch-only --dest /path/to/new-dir --profile $(GUEST_PROFILE)" >&2; \
		exit 2; \
	fi
	@$(PYTHON) tools/run_arm64_guest_lavapipe.py --inputs-dir "$(GUEST_INPUTS_DIR)" --profile "$(GUEST_PROFILE)"

# Remove only known project outputs; never delete an arbitrary caller-supplied OUT_DIR
clean:
	@rm -f "$(OUT_DIR)/frico-gfx-check" \
		"$(OUT_DIR)/frico-gfx-check-dlopen" \
		"$(OUT_DIR)/frico-gfx-check-aarch64" \
		"$(OUT_DIR)/vk_inc/vulkan" \
		"$(OUT_DIR)/vk_inc/vk_video"
	@rmdir "$(OUT_DIR)/vk_inc" 2>/dev/null || true
	@rmdir "$(OUT_DIR)" 2>/dev/null || true
