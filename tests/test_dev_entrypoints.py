# SPDX-License-Identifier: MIT
"""Offline developer entry-point suite; keep established test IDs and discovery."""

if __package__:
    from .dev_entrypoint_cases import plan_base
    from .dev_entrypoint_cases import plan_guards
    from .dev_entrypoint_cases import plan_runtime
    from .dev_entrypoint_cases import fetch_transfers
    from .dev_entrypoint_cases import fetch_guards
    from .dev_entrypoint_cases import native
    from .dev_entrypoint_cases import vm
    from .dev_entrypoint_cases import suites
    from .dev_entrypoint_cases import vm_guards
    from .dev_entrypoint_cases import clean_base
    from .dev_entrypoint_cases import native_boot
else:
    from dev_entrypoint_cases import plan_base
    from dev_entrypoint_cases import plan_guards
    from dev_entrypoint_cases import plan_runtime
    from dev_entrypoint_cases import fetch_transfers
    from dev_entrypoint_cases import fetch_guards
    from dev_entrypoint_cases import native
    from dev_entrypoint_cases import vm
    from dev_entrypoint_cases import suites
    from dev_entrypoint_cases import vm_guards
    from dev_entrypoint_cases import clean_base
    from dev_entrypoint_cases import native_boot


class TestShippedManifestPlan(plan_base.BaseManifestCases, plan_guards.ManifestGuardCases, plan_runtime.RuntimeManifestCases):
    pass


class TestFetchInputsLoopback(fetch_transfers.TransferCases, fetch_guards.TransferGuardCases):
    pass


class TestNativeEntrypoints(native.NativeCases):
    pass


class TestVmBootAndSuiteIsolation(vm.VmCases, suites.SuiteCases, vm_guards.VmGuardCases):
    pass


class TestCleanBaseEntrypoints(clean_base.CleanBaseCases):
    pass


class TestNativeBootEntrypoint(native_boot.NativeBootCases):
    pass


if __name__ == "__main__":
    import unittest

    unittest.main()
