# SPDX-License-Identifier: MIT
"""Offline developer entry-point suite; keep established test IDs and discovery."""

if __package__:
    from .dev_entrypoint_cases import (
        clean_base,
        fetch_guards,
        fetch_transfers,
        native,
        native_boot,
        plan_base,
        plan_guards,
        plan_runtime,
        suites,
        vm,
        vm_guards,
    )
else:
    from dev_entrypoint_cases import (
        clean_base,
        fetch_guards,
        fetch_transfers,
        native,
        native_boot,
        plan_base,
        plan_guards,
        plan_runtime,
        suites,
        vm,
        vm_guards,
    )


class TestShippedManifestPlan(
    plan_base.BaseManifestCases,
    plan_guards.ManifestGuardCases,
    plan_runtime.RuntimeManifestCases,
):
    pass


class TestFetchInputsLoopback(
    fetch_transfers.TransferCases, fetch_guards.TransferGuardCases
):
    pass


class TestNativeEntrypoints(native.NativeCases):
    pass


class TestVmBootAndSuiteIsolation(
    vm.VmCases, suites.SuiteCases, vm_guards.VmGuardCases
):
    pass


class TestCleanBaseEntrypoints(clean_base.CleanBaseCases):
    pass


class TestNativeBootEntrypoint(native_boot.NativeBootCases):
    pass


if __name__ == "__main__":
    import unittest

    unittest.main()
