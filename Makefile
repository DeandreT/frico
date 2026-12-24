# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
#
# Conventional root developer entry points for Frico.
# All default build/test/run targets stay strictly offline and never write
# inside component trees. Only `fetch-inputs` explicitly downloads pinned
# public FOSS inputs into a new private directory outside the repository.

PYTHON ?= python3
SOURCE_EXPORT ?=
INPUTS ?=
OUTPUT ?=
BUNDLE ?=
KERNEL_PROFILE ?= phoenix-7.2-15
PROFILE ?= minimal
WORKDIR ?=
XR_PROBE_BIN ?=
XR_DRIVER_PROBE_BIN ?=
RUST_TARGET_DIR ?=
EXTRA_ARGS ?=

# Prevent GNU Make from export-expanding user variables into recipe environments,
# and single-quote via $(value ...) to prevent both Make and POSIX sh injection.
unexport SOURCE_EXPORT INPUTS OUTPUT BUNDLE KERNEL_PROFILE PROFILE WORKDIR XR_PROBE_BIN XR_DRIVER_PROBE_BIN RUST_TARGET_DIR EXTRA_ARGS
_sq = '$(subst ','\'',$(value $(1)))'

WORKDIR_FLAG = $(if $(strip $(value WORKDIR)),--workdir $(call _sq,WORKDIR),)
NATIVE_WORKDIR_FLAG = $(if $(strip $(value WORKDIR)),--work-dir $(call _sq,WORKDIR),)
XR_PROBE_FLAG = $(if $(strip $(value XR_PROBE_BIN)),--xr-probe-bin $(call _sq,XR_PROBE_BIN),)
XR_DRIVER_PROBE_FLAG = $(if $(strip $(value XR_DRIVER_PROBE_BIN)),--xr-driver-probe-bin $(call _sq,XR_DRIVER_PROBE_BIN),)
RUST_TARGET_FLAG = $(if $(strip $(value RUST_TARGET_DIR)),--target-dir $(call _sq,RUST_TARGET_DIR),)

.PHONY: help check-source-size test test-root test-xr test-graphics test-rust python-quality \
        test-bringup test-bringup-kernel test-bringup-firmware test-bringup-rust fetch-inputs vm-verify vm-boot \
        native-build native-verify native-boot clean-base-plan clean-base-build clean-base-verify

help:
	@printf '%s\n' \
	  'Frico root entry points (offline by default):' \
	  '  make test                                        Run the default isolated offline Python test suites' \
	  '  make test-root                                   Run root Python tests only' \
	  '  make check-source-size [SOURCE_EXPORT=1]          Enforce the 1,200-line first-party source limit' \
	  '  make python-quality PYTHON=python3.15            Check pinned Python tooling, lock, lint, format, and types' \
	  '  make test-bringup                                Run synthetic diagnostic init and image tests' \
	  '  make test-bringup-kernel                         Run synthetic diagnostic Kconfig tests (Python libfdt required)' \
	  '  make test-bringup-firmware                       Run synthetic firmware tests (Brotli, e2fsprogs, pinned DSP ELF or offline build tools, and qemu-aarch64 on x86-64)' \
	  '  make test-bringup-rust RUST_TARGET_DIR=/outside/dir  Run offline diagnostic init policy tests (nightly nextest)' \
	  '  make test-xr                                     Run optional offline xr/ C/C++/ARM64 test suite' \
	  '  make test-graphics                               Run optional offline graphics/ Vulkan/DRM/ARM64 test suite' \
	  '  make test-rust [RUST_TARGET_DIR=/outside/dir]    Run the offline Rust host workspace tests (nightly nextest)' \
	  '  make fetch-inputs INPUTS=/outside/dir            Explicit opt-in: stage pinned public FOSS inputs into a new private dir' \
	  '                                                   (EXTRA_ARGS="--native", "--network-delta", "--pico4-runtime-delta", "--steamframe",' \
	  '                                                   "--include xr-driver|xr-runtime|xr-service|turnip|audio|audio-mismatch-fixtures|network|pico4-runtime|gamescope", or "--include-system-subset")' \
	  '  make clean-base-plan INPUTS=/dir                 Offline: verify staged FOSS inputs for clean ARM64 base (PROFILE=minimal|xr-extended|pico4-runtime; EXTRA_ARGS="--inputs-dir ..." for extra read-only dirs)' \
	  '  make clean-base-build INPUTS=/dir OUTPUT=/new    Offline: build fresh private clean ARM64 base tree via frico_system_base (EXTRA_ARGS="--inputs-dir ..." for extra read-only dirs)' \
	  '  make clean-base-verify OUTPUT=/base-dir          Offline: read-only verification of an existing clean ARM64 base output' \
	  '  make vm-verify INPUTS=/outside/dir               Offline: build xr/ in scratch and verify VM+XR inputs (EXTRA_ARGS="--steamframe"; optional XR_DRIVER_PROBE_BIN=/path)' \
	  '  make vm-boot INPUTS=/outside/dir                 Offline: verify + boot QEMU ARM64 (baseline initramfs or EXTRA_ARGS="--steamframe" joint ext4 + systemd + target + OpenXR)' \
	  '  make native-build INPUTS=/dir OUTPUT=/new-dir    Offline: build fresh private non-flashable native board bundle via frico_native' \
	  '                                                   (opt-in EXTRA_ARGS: --base-dir, --include-manager-profile, --include-standalone-session,' \
	  '                                                   --include-wifi, --include-audio [requires --base-dir], --assemble-rootfs; no activation/replacement)' \
	  '  make native-verify OUTPUT=/bundle-dir            Offline: read-only verification of an existing native board bundle' \
	  '  make native-boot BUNDLE=/dir INPUTS=/dir         Offline: boot verified unmodified native bundle + combined ext4 RO in QEMU' \
	  '                                                   (external ephemeral initramfs, no disk mutation, no hardware; EXTRA_ARGS="--verify-only" / "--ephemeral-overlay",' \
	  '                                                   optional XR_PROBE_BIN=/elf XR_DRIVER_PROBE_BIN=/elf WORKDIR=/scratch)' \
	  '' \
	  'Variables: INPUTS=<path> OUTPUT=<path> BUNDLE=<path> KERNEL_PROFILE=phoenix-7.2-15|default PROFILE=minimal|xr-extended|pico4-runtime WORKDIR=<scratch-dir> XR_PROBE_BIN=<elf> XR_DRIVER_PROBE_BIN=<elf> EXTRA_ARGS="..."'

check-source-size:
	@$(PYTHON) -I -B tools/check_source_size.py $(if $(filter 1,$(value SOURCE_EXPORT)),--source-export)

test: check-source-size
	@$(PYTHON) tools/frico_dev.py --extra-args $(call _sq,EXTRA_ARGS) test

test-root: check-source-size
	@$(PYTHON) tools/frico_dev.py --extra-args $(call _sq,EXTRA_ARGS) test --suite root

python-quality:
	@$(PYTHON) -I -B tools/python_quality.py

test-bringup:
	@$(PYTHON) tools/frico_dev.py --extra-args $(call _sq,EXTRA_ARGS) test --suite bringup-init --suite bringup-image

test-bringup-kernel:
	@$(PYTHON) tools/frico_dev.py --extra-args $(call _sq,EXTRA_ARGS) test --suite bringup-kernel

test-bringup-firmware:
	@$(PYTHON) tools/frico_dev.py --extra-args $(call _sq,EXTRA_ARGS) test --suite bringup-firmware

test-bringup-rust:
	@$(if $(strip $(value RUST_TARGET_DIR)),:,printf '%s\n' 'error: set RUST_TARGET_DIR=/path/to/approved-outside-target' >&2; exit 2)
	@RUSTUP_AUTO_INSTALL=0 cargo +nightly nextest run --manifest-path bringup/init/Cargo.toml --offline --locked $(RUST_TARGET_FLAG)

test-xr:
	@$(MAKE) -C xr test

test-graphics:
	@$(MAKE) -C graphics test

test-rust:
	@RUSTUP_AUTO_INSTALL=0 cargo +nightly nextest run --manifest-path rust/Cargo.toml --workspace --target host-tuple --offline --locked $(RUST_TARGET_FLAG)

fetch-inputs:
	@$(if $(strip $(value INPUTS)),:,printf '%s\n' 'error: set INPUTS=/path/to/new-private-dir-outside-repo' >&2; exit 2)
	@$(PYTHON) tools/frico_dev.py --extra-args $(call _sq,EXTRA_ARGS) fetch-inputs \
	  --dest $(call _sq,INPUTS) \
	  --kernel-profile $(call _sq,KERNEL_PROFILE)

clean-base-plan:
	@$(if $(strip $(value INPUTS)),:,printf '%s\n' 'error: set INPUTS=/path/to/staged-inputs' >&2; exit 2)
	@$(PYTHON) tools/frico_dev.py --extra-args $(call _sq,EXTRA_ARGS) clean-base-plan \
	  --inputs-dir $(call _sq,INPUTS) \
	  --profile $(call _sq,PROFILE)

clean-base-build:
	@$(if $(strip $(value INPUTS)),:,printf '%s\n' 'error: set INPUTS=/path/to/staged-inputs' >&2; exit 2)
	@$(if $(strip $(value OUTPUT)),:,printf '%s\n' 'error: set OUTPUT=/path/to/new-private-clean-base-dir' >&2; exit 2)
	@$(PYTHON) tools/frico_dev.py --extra-args $(call _sq,EXTRA_ARGS) clean-base-build \
	  --inputs-dir $(call _sq,INPUTS) \
	  --output $(call _sq,OUTPUT) \
	  --profile $(call _sq,PROFILE)

clean-base-verify:
	@$(if $(strip $(value OUTPUT)),:,printf '%s\n' 'error: set OUTPUT=/path/to/existing-clean-base-dir' >&2; exit 2)
	@$(PYTHON) tools/frico_dev.py --extra-args $(call _sq,EXTRA_ARGS) clean-base-verify \
	  $(call _sq,OUTPUT)

vm-verify:
	@$(if $(strip $(value INPUTS)),:,printf '%s\n' 'error: set INPUTS=/path/to/staged-inputs' >&2; exit 2)
	@$(PYTHON) tools/frico_dev.py --extra-args $(call _sq,EXTRA_ARGS) vm-boot \
	  --inputs-dir $(call _sq,INPUTS) \
	  --kernel-profile $(call _sq,KERNEL_PROFILE) \
	  --verify-only \
	  $(WORKDIR_FLAG) \
	  $(XR_DRIVER_PROBE_FLAG)

vm-boot:
	@$(if $(strip $(value INPUTS)),:,printf '%s\n' 'error: set INPUTS=/path/to/staged-inputs' >&2; exit 2)
	@$(PYTHON) tools/frico_dev.py --extra-args $(call _sq,EXTRA_ARGS) vm-boot \
	  --inputs-dir $(call _sq,INPUTS) \
	  --kernel-profile $(call _sq,KERNEL_PROFILE) \
	  $(WORKDIR_FLAG) \
	  $(XR_DRIVER_PROBE_FLAG)

native-build:
	@$(if $(strip $(value INPUTS)),:,printf '%s\n' 'error: set INPUTS=/path/to/staged-native-inputs' >&2; exit 2)
	@$(if $(strip $(value OUTPUT)),:,printf '%s\n' 'error: set OUTPUT=/path/to/new-private-bundle-dir' >&2; exit 2)
	@$(PYTHON) tools/frico_dev.py --extra-args $(call _sq,EXTRA_ARGS) native-build \
	  --inputs-dir $(call _sq,INPUTS) \
	  --output $(call _sq,OUTPUT) \
	  $(NATIVE_WORKDIR_FLAG)

native-verify:
	@$(if $(strip $(value OUTPUT)),:,printf '%s\n' 'error: set OUTPUT=/path/to/existing-native-bundle-dir' >&2; exit 2)
	@$(PYTHON) tools/frico_dev.py --extra-args $(call _sq,EXTRA_ARGS) native-verify \
	  $(call _sq,OUTPUT)

native-boot:
	@$(if $(strip $(value BUNDLE))$(strip $(value OUTPUT)),:,printf '%s\n' 'error: set BUNDLE=/path/to/verified-native-bundle-dir' >&2; exit 2)
	@$(if $(strip $(value INPUTS)),:,printf '%s\n' 'error: set INPUTS=/path/to/staged-inputs' >&2; exit 2)
	@$(PYTHON) tools/frico_dev.py --extra-args $(call _sq,EXTRA_ARGS) native-boot \
	  --bundle-dir $(if $(strip $(value BUNDLE)),$(call _sq,BUNDLE),$(call _sq,OUTPUT)) \
	  --inputs-dir $(call _sq,INPUTS) \
	  $(WORKDIR_FLAG) \
	  $(XR_PROBE_FLAG) \
	  $(XR_DRIVER_PROBE_FLAG)
