# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
#
# Conventional root developer entry points for Frico.
# All default build/test/run targets stay strictly offline and never write
# inside component trees. Only `fetch-inputs` explicitly downloads pinned
# public FOSS inputs into a new private directory outside the repository.

PYTHON ?= python3
INPUTS ?=
OUTPUT ?=
KERNEL_PROFILE ?= phoenix-7.2-15
WORKDIR ?=
EXTRA_ARGS ?=

WORKDIR_FLAG := $(if $(strip $(WORKDIR)),--workdir "$(WORKDIR)",)
NATIVE_WORKDIR_FLAG := $(if $(strip $(WORKDIR)),--work-dir "$(WORKDIR)",)

.PHONY: help test test-root test-xr test-graphics fetch-inputs vm-verify vm-boot native-build native-verify

help:
	@printf '%s\n' \
	  'Frico root entry points (offline by default):' \
	  '  make test                              Run core isolated offline Python suites (see component READMEs for sub-suites)' \
	  '  make test-root                         Run root Python tests only' \
	  '  make test-xr                           Run optional offline xr/ C/C++/ARM64 test suite' \
	  '  make test-graphics                     Run optional offline graphics/ Vulkan/DRM/ARM64 test suite' \
	  '  make fetch-inputs INPUTS=/outside/dir  Explicit opt-in: stage pinned public FOSS inputs into a new private dir' \
	  '                                         (EXTRA_ARGS="--native", "--steamframe", "--include xr-driver|xr-runtime|xr-service|turnip|audio|audio-mismatch-fixtures", or "--include-system-subset")' \
	  '  make vm-verify INPUTS=/outside/dir     Offline: build xr/ in temp scratch and verify pinned VM+XR inputs (EXTRA_ARGS="--steamframe" for joint ext4)' \
	  '  make vm-boot INPUTS=/outside/dir       Offline: verify + boot QEMU ARM64 (baseline initramfs or EXTRA_ARGS="--steamframe" joint ext4 + systemd + target + OpenXR)' \
	  '  make native-build INPUTS=/dir OUTPUT=/new-dir  Offline: build fresh private non-flashable native board bundle via frico_native' \
	  '  make native-verify OUTPUT=/bundle-dir          Offline: read-only verification of an existing native board bundle' \
	  '' \
	  'Variables: INPUTS=<path> OUTPUT=<path> KERNEL_PROFILE=phoenix-7.2-15|default WORKDIR=<scratch-dir> EXTRA_ARGS="..."'

test:
	@$(PYTHON) tools/frico_dev.py test $(EXTRA_ARGS)

test-root:
	@$(PYTHON) tools/frico_dev.py test --suite root $(EXTRA_ARGS)

test-xr:
	@$(MAKE) -C xr test

test-graphics:
	@$(MAKE) -C graphics test

fetch-inputs:
	@test -n "$(strip $(INPUTS))" || { echo "error: set INPUTS=/path/to/new-private-dir-outside-repo" >&2; exit 2; }
	@$(PYTHON) tools/frico_dev.py fetch-inputs \
	  --dest "$(INPUTS)" \
	  --kernel-profile "$(KERNEL_PROFILE)" \
	  $(EXTRA_ARGS)

vm-verify:
	@test -n "$(strip $(INPUTS))" || { echo "error: set INPUTS=/path/to/staged-inputs" >&2; exit 2; }
	@$(PYTHON) tools/frico_dev.py vm-boot \
	  --inputs-dir "$(INPUTS)" \
	  --kernel-profile "$(KERNEL_PROFILE)" \
	  --verify-only \
	  $(WORKDIR_FLAG) \
	  $(EXTRA_ARGS)

vm-boot:
	@test -n "$(strip $(INPUTS))" || { echo "error: set INPUTS=/path/to/staged-inputs" >&2; exit 2; }
	@$(PYTHON) tools/frico_dev.py vm-boot \
	  --inputs-dir "$(INPUTS)" \
	  --kernel-profile "$(KERNEL_PROFILE)" \
	  $(WORKDIR_FLAG) \
	  $(EXTRA_ARGS)

native-build:
	@test -n "$(strip $(INPUTS))" || { echo "error: set INPUTS=/path/to/staged-native-inputs" >&2; exit 2; }
	@test -n "$(strip $(OUTPUT))" || { echo "error: set OUTPUT=/path/to/new-private-bundle-dir" >&2; exit 2; }
	@$(PYTHON) tools/frico_dev.py native-build \
	  --inputs-dir "$(INPUTS)" \
	  --output "$(OUTPUT)" \
	  $(NATIVE_WORKDIR_FLAG) \
	  $(EXTRA_ARGS)

native-verify:
	@test -n "$(strip $(OUTPUT))" || { echo "error: set OUTPUT=/path/to/existing-native-bundle-dir" >&2; exit 2; }
	@$(PYTHON) tools/frico_dev.py native-verify \
	  "$(OUTPUT)" \
	  $(EXTRA_ARGS)
