# SPDX-License-Identifier: MIT
"""Synthetic loopback HTTP server for fetch tests."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import tempfile
import threading
import unittest
from .fixtures import _sha256_bytes, _write_fake_repo


class LoopbackFixture(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.fake_repo = self.root / "repo"
        self.kernel_bytes = b"KERNEL-BYTES-" + os.urandom(64)
        self.pkg_bytes = b"PKG-BYTES-" + os.urandom(64)
        self.xr_bytes = b"XR-BYTES-" + os.urandom(64)
        self.sys_bytes = b"SYS-BYTES-" + os.urandom(64)
        self.systemd_bytes = b"SYSTEMD-BYTES-" + os.urandom(64)
        self.target_bytes = b"TARGET-BYTES-" + os.urandom(64)
        self.vk_loader_bytes = b"VULKAN-LOADER-" + os.urandom(64)
        self.dtb_bytes = b"DTB-BYTES-" + os.urandom(32)
        self.kcfg_bytes = b"CONFIG_EXT4_FS=y\n" + os.urandom(16)
        self.kver_bytes = b"7.2.0-pico4\n"
        self.drv_extra_bytes = b"BLAS-BYTES-" + os.urandom(32)
        self.rt_extra_bytes = b"LIBBSD-BYTES-" + os.urandom(32)
        self.audio_bytes = b"PW-168-" + os.urandom(32)
        self.audio_mm_bytes = b"PW-149-MM-" + os.urandom(32)
        self.turnip_mesa_bytes = b"TURNIP-MESA-" + os.urandom(32)
        self.turnip_disp_bytes = b"LIBDISP-INFO-" + os.urandom(32)
        self.lavapipe_bytes = b"LAVAPIPE-SWRAST-" + os.urandom(32)
        self.net_nm_bytes = b"NM-152-" + os.urandom(32)
        self.net_krb5_bytes = b"KRB5-MIT-" + os.urandom(32)
        self.net_lock_bytes = b"networkmanager=1.52.1-1.1\n" + os.urandom(16)
        self.pico4_rt_bytes = b"PYTHON-313-" + os.urandom(32)
        self.gamescope_bytes = b"GAMESCOPE-31628-" + os.urandom(32)
        self.gamescope_svt_bytes = b"SVT-AV1-312-" + os.urandom(32)
        self.gamescope_avif_bytes = b"LIBAVIF-130-" + os.urandom(32)
        self.sums_bytes = (
            f"{_sha256_bytes(self.sys_bytes)}  pico4-base-test.pkg.tar.zst\n"
            f"{_sha256_bytes(self.target_bytes)}  pico4-monado-test.pkg.tar.zst\n"
        ).encode("utf-8")
        self.routes: dict[str, tuple[int, dict[str, str], bytes]] = {}
        self.seen_requests: list[tuple[str, dict[str, str]]] = []

        test_case = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                test_case.seen_requests.append((self.path, dict(self.headers.items())))
                status, headers, body = test_case.routes.get(
                    self.path, (404, {}, b"not found")
                )
                self.send_response(status)
                for key, val in headers.items():
                    self.send_header(key, val)
                self.end_headers()
                if body:
                    self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                return

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{port}"
        self.routes = {
            "/redirect-kernel": (
                302,
                {"Location": f"{self.base_url}/phoenix-7.2-15-Image.gz"},
                b"",
            ),
            "/phoenix-7.2-15-Image.gz": (
                200,
                {"Content-Length": str(len(self.kernel_bytes))},
                self.kernel_bytes,
            ),
            "/filesystem-test.pkg.tar.zst": (
                200,
                {"Content-Length": str(len(self.pkg_bytes))},
                self.pkg_bytes,
            ),
            "/openxr-test.pkg.tar.zst": (
                200,
                {"Content-Length": str(len(self.xr_bytes))},
                self.xr_bytes,
            ),
            "/pico4-base-test.pkg.tar.zst": (
                200,
                {"Content-Length": str(len(self.sys_bytes))},
                self.sys_bytes,
            ),
            "/systemd-test.pkg.tar.zst": (
                200,
                {"Content-Length": str(len(self.systemd_bytes))},
                self.systemd_bytes,
            ),
            "/pico4-monado-test.pkg.tar.zst": (
                200,
                {"Content-Length": str(len(self.target_bytes))},
                self.target_bytes,
            ),
            "/SHA256SUMS": (
                200,
                {"Content-Length": str(len(self.sums_bytes))},
                self.sums_bytes,
            ),
            "/vulkan-icd-loader-test.pkg.tar.zst": (
                200,
                {"Content-Length": str(len(self.vk_loader_bytes))},
                self.vk_loader_bytes,
            ),
            "/sm8250-pico4-phoenix.dtb": (
                200,
                {"Content-Length": str(len(self.dtb_bytes))},
                self.dtb_bytes,
            ),
            "/config": (
                200,
                {"Content-Length": str(len(self.kcfg_bytes))},
                self.kcfg_bytes,
            ),
            "/version": (
                200,
                {"Content-Length": str(len(self.kver_bytes))},
                self.kver_bytes,
            ),
            "/blas-test.pkg.tar.zst": (
                200,
                {"Content-Length": str(len(self.drv_extra_bytes))},
                self.drv_extra_bytes,
            ),
            "/libbsd-test.pkg.tar.zst": (
                200,
                {"Content-Length": str(len(self.rt_extra_bytes))},
                self.rt_extra_bytes,
            ),
            "/libpipewire-1:1.6.8-1.2-aarch64.pkg.tar.zst": (
                200,
                {"Content-Length": str(len(self.audio_bytes))},
                self.audio_bytes,
            ),
            "/libpipewire-1:1.4.9-1-aarch64.pkg.tar.zst": (
                200,
                {"Content-Length": str(len(self.audio_mm_bytes))},
                self.audio_mm_bytes,
            ),
            "/deckard-mesa-test.pkg.tar.zst": (
                200,
                {"Content-Length": str(len(self.turnip_mesa_bytes))},
                self.turnip_mesa_bytes,
            ),
            "/overpressure-libdisplay-info-test.pkg.tar.zst": (
                200,
                {"Content-Length": str(len(self.turnip_disp_bytes))},
                self.turnip_disp_bytes,
            ),
            "/vulkan-swrast-test.pkg.tar.zst": (
                200,
                {"Content-Length": str(len(self.lavapipe_bytes))},
                self.lavapipe_bytes,
            ),
            "/redirect-packages-lock": (
                302,
                {"Location": f"{self.base_url}/packages.lock"},
                b"",
            ),
            "/packages.lock": (
                200,
                {"Content-Length": str(len(self.net_lock_bytes))},
                self.net_lock_bytes,
            ),
            "/networkmanager-test.pkg.tar.zst": (
                200,
                {"Content-Length": str(len(self.net_nm_bytes))},
                self.net_nm_bytes,
            ),
            "/krb5-test.pkg.tar.zst": (
                200,
                {"Content-Length": str(len(self.net_krb5_bytes))},
                self.net_krb5_bytes,
            ),
            "/python-test.pkg.tar.zst": (
                200,
                {"Content-Length": str(len(self.pico4_rt_bytes))},
                self.pico4_rt_bytes,
            ),
            "/overpressure-gamescope-test.pkg.tar.zst": (
                200,
                {"Content-Length": str(len(self.gamescope_bytes))},
                self.gamescope_bytes,
            ),
            "/svt-av1-test.pkg.tar.zst": (
                200,
                {"Content-Length": str(len(self.gamescope_svt_bytes))},
                self.gamescope_svt_bytes,
            ),
            "/libavif-test.pkg.tar.zst": (
                200,
                {"Content-Length": str(len(self.gamescope_avif_bytes))},
                self.gamescope_avif_bytes,
            ),
        }
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

        _write_fake_repo(
            self.fake_repo,
            base_url=self.base_url,
            kernel_bytes=self.kernel_bytes,
            pkg_bytes=self.pkg_bytes,
            xr_bytes=self.xr_bytes,
            sys_bytes=self.sys_bytes,
            systemd_bytes=self.systemd_bytes,
            target_bytes=self.target_bytes,
            sums_bytes=self.sums_bytes,
            vk_loader_bytes=self.vk_loader_bytes,
            dtb_bytes=self.dtb_bytes,
            kcfg_bytes=self.kcfg_bytes,
            kver_bytes=self.kver_bytes,
            drv_extra_bytes=self.drv_extra_bytes,
            rt_extra_bytes=self.rt_extra_bytes,
            audio_bytes=self.audio_bytes,
            audio_mm_bytes=self.audio_mm_bytes,
            turnip_mesa_bytes=self.turnip_mesa_bytes,
            turnip_disp_bytes=self.turnip_disp_bytes,
            lavapipe_bytes=self.lavapipe_bytes,
            net_nm_bytes=self.net_nm_bytes,
            net_krb5_bytes=self.net_krb5_bytes,
            net_lock_bytes=self.net_lock_bytes,
            pico4_rt_bytes=self.pico4_rt_bytes,
            gamescope_bytes=self.gamescope_bytes,
            gamescope_svt_bytes=self.gamescope_svt_bytes,
            gamescope_avif_bytes=self.gamescope_avif_bytes,
            sys_pkg_limit=512,
        )

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self._tmp.cleanup()
