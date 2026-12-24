# SPDX-License-Identifier: MIT
"""TransferGuard developer entry-point cases."""

from __future__ import annotations

import os

from .fixtures import frico_dev
from .loopback_fixture import LoopbackFixture


class TransferGuardCases(LoopbackFixture):
    def test_refuses_inside_repo_symlink_existing_and_dangling_destinations(
        self,
    ) -> None:
        inside = self.fake_repo / "sub-inputs"
        with self.assertRaisesRegex(frico_dev.DevToolError, "outside the repository"):
            frico_dev.stage_inputs(
                dest=inside,
                repo_root=self.fake_repo,
                dry_run=True,
                allowed_initial_hosts=frozenset({"127.0.0.1"}),
                allowed_schemes=frozenset({"http"}),
            )

        with self.assertRaisesRegex(frico_dev.DevToolError, "outside the repository"):
            frico_dev.stage_inputs(
                dest=self.fake_repo,
                repo_root=self.fake_repo,
                dry_run=True,
                allowed_initial_hosts=frozenset({"127.0.0.1"}),
                allowed_schemes=frozenset({"http"}),
            )

        link_to_repo = self.root / "alias-repo"
        os.symlink(self.fake_repo, link_to_repo)
        with self.assertRaisesRegex(frico_dev.DevToolError, "outside the repository"):
            frico_dev.stage_inputs(
                dest=link_to_repo / "escaped",
                repo_root=self.fake_repo,
                dry_run=True,
                allowed_initial_hosts=frozenset({"127.0.0.1"}),
                allowed_schemes=frozenset({"http"}),
            )

        existing = self.root / "already-exists"
        existing.mkdir()
        with self.assertRaisesRegex(frico_dev.DevToolError, "already exists"):
            frico_dev.stage_inputs(
                dest=existing,
                repo_root=self.fake_repo,
                dry_run=True,
                allowed_initial_hosts=frozenset({"127.0.0.1"}),
                allowed_schemes=frozenset({"http"}),
            )

        dangling = self.root / "dangling-link"
        os.symlink(self.root / "nonexistent-target", dangling)
        with self.assertRaisesRegex(frico_dev.DevToolError, "already exists"):
            frico_dev.stage_inputs(
                dest=dangling,
                repo_root=self.fake_repo,
                dry_run=True,
                allowed_initial_hosts=frozenset({"127.0.0.1"}),
                allowed_schemes=frozenset({"http"}),
            )
        self.assertEqual(self.seen_requests, [])

    def test_rolls_back_on_sha256_mismatch(self) -> None:
        self.routes["/openxr-test.pkg.tar.zst"] = (
            200,
            {"Content-Length": str(len(self.xr_bytes))},
            b"Z" * len(self.xr_bytes),
        )
        dest = self.root / "bad-hash-dest"
        with self.assertRaisesRegex(frico_dev.DevToolError, "SHA-256 mismatch"):
            frico_dev.stage_inputs(
                dest=dest,
                repo_root=self.fake_repo,
                allowed_initial_hosts=frozenset({"127.0.0.1"}),
                allowed_redirect_hosts=frozenset({"127.0.0.1"}),
                allowed_schemes=frozenset({"http"}),
            )
        self.assertFalse(os.path.lexists(dest))

    def test_rolls_back_on_oversized_stream_without_content_length(self) -> None:
        # Exceeds sys_pkg_limit=512 without sending Content-Length.
        self.routes["/pico4-base-test.pkg.tar.zst"] = (200, {}, b"A" * 2048)
        dest = self.root / "oversized-dest"
        with self.assertRaisesRegex(frico_dev.DevToolError, "exceeded size bound"):
            frico_dev.stage_inputs(
                dest=dest,
                repo_root=self.fake_repo,
                include_system_subset=True,
                allowed_initial_hosts=frozenset({"127.0.0.1"}),
                allowed_redirect_hosts=frozenset({"127.0.0.1"}),
                allowed_schemes=frozenset({"http"}),
            )
        self.assertFalse(os.path.lexists(dest))

    def test_refuses_disallowed_redirect_host(self) -> None:
        self.routes["/redirect-kernel"] = (
            302,
            {"Location": "http://evil.invalid/phoenix-7.2-15-Image.gz"},
            b"",
        )
        dest = self.root / "bad-redirect-dest"
        with self.assertRaisesRegex(frico_dev.DevToolError, "allowlist"):
            frico_dev.stage_inputs(
                dest=dest,
                repo_root=self.fake_repo,
                allowed_initial_hosts=frozenset({"127.0.0.1"}),
                allowed_redirect_hosts=frozenset({"127.0.0.1"}),
                allowed_schemes=frozenset({"http"}),
            )
        self.assertFalse(os.path.lexists(dest))

    def test_refuses_excessive_redirects(self) -> None:
        self.routes["/redirect-kernel"] = (
            302,
            {"Location": f"{self.base_url}/r1"},
            b"",
        )
        for step in range(1, 7):
            self.routes[f"/r{step}"] = (
                302,
                {"Location": f"{self.base_url}/r{step + 1}"},
                b"",
            )
        dest = self.root / "loop-redirect-dest"
        with self.assertRaisesRegex(frico_dev.DevToolError, "Too many HTTP redirects"):
            frico_dev.stage_inputs(
                dest=dest,
                repo_root=self.fake_repo,
                allowed_initial_hosts=frozenset({"127.0.0.1"}),
                allowed_redirect_hosts=frozenset({"127.0.0.1"}),
                allowed_schemes=frozenset({"http"}),
            )
        self.assertFalse(os.path.lexists(dest))

    def test_refuses_nonfinite_timeout(self) -> None:
        dest = self.root / "timeout-dest"
        for bad in (float("nan"), float("inf"), 0.0, 999.0):
            with self.assertRaisesRegex(frico_dev.DevToolError, "--timeout"):
                frico_dev.stage_inputs(
                    dest=dest,
                    repo_root=self.fake_repo,
                    timeout=bad,
                    dry_run=True,
                    allowed_initial_hosts=frozenset({"127.0.0.1"}),
                    allowed_schemes=frozenset({"http"}),
                )
