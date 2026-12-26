// SPDX-License-Identifier: MIT
//! Direct Rust CLI and bridge tests for read-only `--handoff-dtb` consistency checks.

use std::fs::{self, Permissions};
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use artifact_integrity::digest::Sha256Digest;
use boot_image::{Action, KernelFormat, Options, run};
use flate2::{Compression, GzBuilder};
use serde_json::{Value, json};
use tempfile::TempDir;

const DTB_NAME: &str = "sm8250-pico4-phoenix.dtb";
const PRODUCTION_MARKER: &[u8] = b"FRICO_PHOENIX_DIAG_INIT_PHYSICAL_V1";
const CONFIG: &[u8] = b"CONFIG_ARM64=y\n\
CONFIG_ARM64_4K_PAGES=y\n\
CONFIG_BLK_DEV_INITRD=y\n\
CONFIG_RD_GZIP=y\n\
CONFIG_BINFMT_ELF=y\n\
CONFIG_DEBUG_FS=y\n\
CONFIG_DEBUG_FS_ALLOW_NONE=y\n\
# CONFIG_DEBUG_FS_ALLOW_ALL is not set\n\
# CONFIG_BLOCK is not set\n\
CONFIG_INITRAMFS_SOURCE=\"\"\n\
CONFIG_CMDLINE=\"\"\n";

fn pad4(out: &mut Vec<u8>) {
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

struct FdtBuilder {
    body: Vec<u8>,
    strings: Vec<u8>,
    reservations: Vec<(u64, u64)>,
}

impl FdtBuilder {
    fn new() -> Self {
        Self {
            body: Vec::new(),
            strings: Vec::new(),
            reservations: Vec::new(),
        }
    }

    fn memreserve(&mut self, addr: u64, size: u64) {
        self.reservations.push((addr, size));
    }

    fn begin(&mut self, name: &[u8]) {
        self.body.extend_from_slice(&1u32.to_be_bytes());
        self.body.extend_from_slice(name);
        self.body.push(0);
        pad4(&mut self.body);
    }

    fn end_node(&mut self) {
        self.body.extend_from_slice(&2u32.to_be_bytes());
    }

    fn prop(&mut self, name: &[u8], value: &[u8]) {
        let offset = self.strings.len() as u32;
        self.strings.extend_from_slice(name);
        self.strings.push(0);
        self.body.extend_from_slice(&3u32.to_be_bytes());
        self.body
            .extend_from_slice(&(value.len() as u32).to_be_bytes());
        self.body.extend_from_slice(&offset.to_be_bytes());
        self.body.extend_from_slice(value);
        pad4(&mut self.body);
    }

    fn thermal_providers(&mut self, first_input: Option<u32>) {
        for (unit, handle, count) in [("c263000", 1u32, 16u32), ("c265000", 2, 9)] {
            self.begin(format!("thermal-sensor@{unit}").as_bytes());
            self.prop(b"compatible", b"qcom,sm8250-tsens\0qcom,tsens-v2\0");
            self.prop(b"phandle", &handle.to_be_bytes());
            self.prop(b"#qcom,sensors", &count.to_be_bytes());
            self.prop(b"#thermal-sensor-cells", &1u32.to_be_bytes());
            self.end_node();
        }
        self.begin(b"spmi@c440000");
        for i in 0..3u32 {
            self.begin(format!("pmic@{}", i * 2).as_bytes());
            self.begin(b"temp-alarm@2400");
            self.prop(b"compatible", b"qcom,spmi-temp-alarm\0");
            self.prop(b"reg", &0x2400u32.to_be_bytes());
            self.prop(b"io-channel-names", b"thermal\0");
            let adc = 6 + i;
            if let Some(input) = if i == 0 { first_input } else { Some(adc) } {
                self.prop(b"io-channels", &[input, 6].map(u32::to_be_bytes).concat());
            }
            self.prop(b"phandle", &(3 + i).to_be_bytes());
            self.prop(b"#thermal-sensor-cells", &0u32.to_be_bytes());
            self.end_node();
            self.begin(b"adc@3100");
            self.prop(b"compatible", b"qcom,spmi-adc5\0");
            self.prop(b"reg", &0x3100u32.to_be_bytes());
            self.prop(b"phandle", &adc.to_be_bytes());
            self.prop(b"#io-channel-cells", &1u32.to_be_bytes());
            self.begin(b"channel@6");
            self.prop(b"reg", &6u32.to_be_bytes());
            self.prop(b"qcom,pre-scaling", &[1, 1].map(u32::to_be_bytes).concat());
            self.end_node();
            self.end_node();
            self.end_node();
        }
        self.end_node();
    }

    fn thermal_zones(&mut self) {
        self.begin(b"thermal-zones");
        let mut zone = |name: &str, spec: &[u32], limit: u32| {
            self.begin(format!("{name}-thermal").as_bytes());
            self.prop(
                b"thermal-sensors",
                &spec
                    .iter()
                    .flat_map(|n| n.to_be_bytes())
                    .collect::<Vec<_>>(),
            );
            self.begin(b"trips");
            self.begin(b"trip-point0");
            self.prop(b"type", b"critical\0");
            self.prop(b"temperature", &limit.to_be_bytes());
            self.prop(b"hysteresis", &1000u32.to_be_bytes());
            self.end_node();
            self.end_node();
            self.end_node();
        };
        for i in 0..4 {
            zone(&format!("cpu{i}"), &[1, i + 1], 110_000);
            zone(&format!("cpu{}-top", i + 4), &[1, i + 7], 110_000);
            zone(&format!("cpu{}-bottom", i + 4), &[1, i + 11], 110_000);
        }
        zone("gpu-top", &[1, 15], 110_000);
        zone("gpu-bottom", &[2, 8], 110_000);
        zone("pm8150", &[3], 145_000);
        zone("pm8150b", &[4], 145_000);
        zone("pm8150l", &[5], 145_000);
        self.end_node();
    }

    fn finish(mut self) -> Vec<u8> {
        self.body.extend_from_slice(&9u32.to_be_bytes());
        let mut rsv = Vec::with_capacity((self.reservations.len() + 1) * 16);
        for (addr, size) in self.reservations {
            rsv.extend_from_slice(&addr.to_be_bytes());
            rsv.extend_from_slice(&size.to_be_bytes());
        }
        rsv.extend_from_slice(&[0u8; 16]);
        let off_rsv = 40u32;
        let off_struct = off_rsv + rsv.len() as u32;
        let off_strings = off_struct + self.body.len() as u32;
        let total = off_strings + self.strings.len() as u32;
        let mut out = Vec::with_capacity(total as usize);
        for word in [
            0xd00d_feed,
            total,
            off_struct,
            off_strings,
            off_rsv,
            17,
            16,
            0,
            self.strings.len() as u32,
            self.body.len() as u32,
        ] {
            out.extend_from_slice(&word.to_be_bytes());
        }
        out.extend_from_slice(&rsv);
        out.extend_from_slice(&self.body);
        out.extend_from_slice(&self.strings);
        out
    }
}

fn tuples_2x2(spans: &[(u64, u64)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(spans.len() * 16);
    for &(addr, size) in spans {
        out.extend_from_slice(&addr.to_be_bytes());
        out.extend_from_slice(&size.to_be_bytes());
    }
    out
}

#[derive(Clone)]
struct TreeSpec {
    compat: Vec<u8>,
    include_chosen: bool,
    chosen_bootargs: Option<Vec<u8>>,
    chosen_initrd: Option<(Vec<u8>, Vec<u8>)>,
    chosen_extra: Option<(Vec<u8>, Vec<u8>)>,
    banks: Vec<(u64, u64)>,
    memory_extra: Option<(Vec<u8>, Vec<u8>)>,
    memreserves: Vec<(u64, u64)>,
    static_reserved: Vec<(u64, u64)>,
    single_child: bool,
    ordinary: Option<u64>,
    disabled_reserved: Option<(u64, u64)>,
    dynamic_size: Option<u64>,
    heap: bool,
    reserved_ranges_prop: Option<Vec<u8>>,
    ufs_host_status: Vec<u8>,
    ufs_phy_status: Vec<u8>,
    utmi: Option<&'static [u8]>,
    child_utmi: bool,
    usb_phys: &'static [u8],
    first_input: Option<u32>,
    phy_alias: Option<u32>,
    root_extra: Option<(Vec<u8>, Vec<u8>)>,
}

impl TreeSpec {
    fn packaged() -> Self {
        Self {
            compat: b"pico,phoenix\0qcom,sm8250\0".to_vec(),
            include_chosen: false,
            chosen_bootargs: None,
            chosen_initrd: None,
            chosen_extra: None,
            banks: Vec::new(),
            memory_extra: None,
            memreserves: Vec::new(),
            static_reserved: Vec::new(),
            single_child: false,
            ordinary: None,
            disabled_reserved: None,
            dynamic_size: None,
            heap: false,
            reserved_ranges_prop: Some(Vec::new()),
            ufs_host_status: b"disabled\0".to_vec(),
            ufs_phy_status: b"disabled\0".to_vec(),
            utmi: Some(b""),
            child_utmi: false,
            usb_phys: b"\0\0\0\xc8",
            first_input: Some(6),
            phy_alias: None,
            root_extra: None,
        }
    }

    fn build(&self) -> Vec<u8> {
        let mut fdt = FdtBuilder::new();
        for &(addr, size) in &self.memreserves {
            fdt.memreserve(addr, size);
        }
        fdt.begin(b"");
        fdt.prop(b"compatible", &self.compat);
        fdt.prop(b"#address-cells", &2u32.to_be_bytes());
        fdt.prop(b"#size-cells", &2u32.to_be_bytes());
        if let Some((ref k, ref v)) = self.root_extra {
            fdt.prop(k, v);
        }
        if self.include_chosen {
            fdt.begin(b"chosen");
            if let Some(ref args) = self.chosen_bootargs {
                fdt.prop(b"bootargs", args);
            }
            if let Some((ref start, ref end)) = self.chosen_initrd {
                fdt.prop(b"linux,initrd-start", start);
                fdt.prop(b"linux,initrd-end", end);
            }
            if let Some((ref k, ref v)) = self.chosen_extra {
                fdt.prop(k, v);
            }
            fdt.end_node();
        }
        if !self.banks.is_empty() {
            fdt.begin(b"memory@100000000");
            fdt.prop(b"device_type", b"memory\0");
            fdt.prop(b"reg", &tuples_2x2(&self.banks));
            if let Some((ref k, ref v)) = self.memory_extra {
                fdt.prop(k, v);
            }
            fdt.end_node();
        }
        if !self.static_reserved.is_empty()
            || self.heap
            || self.disabled_reserved.is_some()
            || self.dynamic_size.is_some()
        {
            fdt.begin(b"reserved-memory");
            fdt.prop(b"#address-cells", &2u32.to_be_bytes());
            fdt.prop(b"#size-cells", &2u32.to_be_bytes());
            if let Some(ref ranges) = self.reserved_ranges_prop {
                fdt.prop(b"ranges", ranges);
            }
            let width = if self.single_child { usize::MAX } else { 1 };
            for entries in self.static_reserved.chunks(width) {
                fdt.begin(format!("static-tz@{:x}", entries[0].0).as_bytes());
                fdt.prop(b"reg", &tuples_2x2(entries));
                if Some(entries[0].0) != self.ordinary {
                    fdt.prop(b"no-map", b"");
                }
                fdt.end_node();
            }
            if let Some((addr, size)) = self.disabled_reserved {
                fdt.begin(b"ramoops@b0000000");
                fdt.prop(b"reg", &tuples_2x2(&[(addr, size)]));
                fdt.prop(b"status", b"disabled\0");
                fdt.end_node();
            }
            if self.heap {
                fdt.begin(b"adsp-rpc-heap");
                fdt.prop(b"compatible", b"shared-dma-pool\0");
                fdt.prop(b"reusable", b"");
                fdt.prop(b"size", &0xc00000u64.to_be_bytes());
                fdt.prop(b"alignment", &0x400000u64.to_be_bytes());
                fdt.prop(b"alloc-ranges", &tuples_2x2(&[(0, 0xffffffff)]));
                fdt.end_node();
            } else if let Some(size) = self.dynamic_size {
                fdt.begin(b"dynamic-cma");
                fdt.prop(b"size", &size.to_be_bytes());
                fdt.prop(b"alignment", &0x10_0000u64.to_be_bytes());
                fdt.end_node();
            }
            fdt.end_node();
        }
        fdt.begin(b"psci");
        fdt.prop(b"compatible", b"arm,psci-1.0\0");
        fdt.prop(b"method", b"smc\0");
        fdt.end_node();
        fdt.begin(b"soc@0");
        fdt.prop(b"compatible", b"simple-bus\0");
        fdt.prop(b"#address-cells", &2u32.to_be_bytes());
        fdt.prop(b"#size-cells", &2u32.to_be_bytes());
        fdt.prop(
            b"ranges",
            &[0, 0, 1u64 << 36].map(u64::to_be_bytes).concat(),
        );
        fdt.begin(b"restart@c264000");
        fdt.prop(b"compatible", b"qcom,pshold\0");
        fdt.prop(b"reg", &tuples_2x2(&[(0x0c26_4000, 4)]));
        fdt.end_node();
        fdt.begin(b"ufshc@1d84000");
        fdt.prop(b"compatible", b"qcom,sm8250-ufshc\0jedec,ufs-2.0\0");
        fdt.prop(b"status", &self.ufs_host_status);
        fdt.end_node();
        fdt.begin(b"phy@1d87000");
        fdt.prop(b"compatible", b"qcom,sm8250-qmp-ufs-phy\0");
        fdt.prop(b"status", &self.ufs_phy_status);
        fdt.end_node();
        if self.include_chosen {
            fdt.begin(b"usb@a6f8800");
            fdt.prop(b"compatible", b"qcom,sm8250-dwc3\0qcom,dwc3\0");
            if let Some(value) = self.utmi {
                fdt.prop(b"qcom,select-utmi-as-pipe-clk", value);
            }
            fdt.begin(b"usb@a600000");
            fdt.prop(b"compatible", b"snps,dwc3\0");
            fdt.prop(b"dr_mode", b"peripheral\0");
            fdt.prop(b"maximum-speed", b"high-speed\0");
            fdt.prop(b"phy-names", b"usb2-phy\0");
            fdt.prop(b"phys", self.usb_phys);
            if self.child_utmi {
                fdt.prop(b"qcom,select-utmi-as-pipe-clk", b"");
            }
            fdt.end_node();
            fdt.end_node();
            fdt.begin(b"phy@88e3000");
            fdt.prop(
                b"compatible",
                b"qcom,sm8250-usb-hs-phy\0qcom,usb-snps-hs-7nm-phy\0",
            );
            fdt.prop(b"#phy-cells", &0u32.to_be_bytes());
            fdt.prop(b"phandle", &200u32.to_be_bytes());
            if let Some(alias) = self.phy_alias {
                fdt.prop(b"linux,phandle", &alias.to_be_bytes());
            }
            fdt.end_node();
            fdt.thermal_providers(self.first_input);
        }
        fdt.end_node();
        if self.include_chosen {
            fdt.thermal_zones();
        }
        fdt.end_node();
        fdt.finish()
    }
}

fn synthetic_kernel() -> Vec<u8> {
    let mut data = vec![0u8; 1024];
    data[8..16].copy_from_slice(&0x8_0000u64.to_le_bytes());
    data[16..24].copy_from_slice(&(4u64 << 20).to_le_bytes());
    data[24..32].copy_from_slice(&10u64.to_le_bytes());
    data[56..60].copy_from_slice(&0x644d_5241u32.to_le_bytes());
    data
}

fn synthetic_elf() -> Vec<u8> {
    let mut data = vec![0u8; 256];
    data[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    data[16..18].copy_from_slice(&2u16.to_le_bytes());
    data[18..20].copy_from_slice(&183u16.to_le_bytes());
    data[20..24].copy_from_slice(&1u32.to_le_bytes());
    data[24..32].copy_from_slice(&0x0040_00c0u64.to_le_bytes());
    data[32..40].copy_from_slice(&64u64.to_le_bytes());
    data[52..54].copy_from_slice(&64u16.to_le_bytes());
    data[54..56].copy_from_slice(&56u16.to_le_bytes());
    data[56..58].copy_from_slice(&1u16.to_le_bytes());
    data[64..68].copy_from_slice(&1u32.to_le_bytes());
    data[68..72].copy_from_slice(&5u32.to_le_bytes());
    data[80..88].copy_from_slice(&0x0040_0000u64.to_le_bytes());
    data[96..104].copy_from_slice(&256u64.to_le_bytes());
    data[104..112].copy_from_slice(&256u64.to_le_bytes());
    data[112..120].copy_from_slice(&4096u64.to_le_bytes());
    data[192..192 + PRODUCTION_MARKER.len()].copy_from_slice(PRODUCTION_MARKER);
    data
}

fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
    let mut enc = GzBuilder::new()
        .mtime(0)
        .operating_system(255)
        .write(Vec::new(), Compression::best());
    enc.write_all(raw).expect("write gzip");
    enc.finish().expect("finish gzip")
}

struct TestStage {
    _dir: TempDir,
    root: PathBuf,
    bundle: PathBuf,
    audit: PathBuf,
    init: PathBuf,
    init_sha: String,
    boot_image: PathBuf,
    ramdisk_len: u64,
}

impl TestStage {
    fn new(packaged_dtb: &[u8]) -> Self {
        let dir = TempDir::new().expect("create temp dir");
        let root = dir.path().to_path_buf();
        fs::set_permissions(&root, Permissions::from_mode(0o700)).expect("chmod root");
        let bundle = root.join("bundle-do-not-echo");
        fs::create_dir(&bundle).expect("mkdir bundle");
        fs::set_permissions(&bundle, Permissions::from_mode(0o700)).expect("chmod bundle");

        let image = synthetic_kernel();
        let gzip = gzip_bytes(&image);
        fs::write(bundle.join("Image"), &image).expect("write Image");
        fs::write(bundle.join("Image.gz"), &gzip).expect("write Image.gz");
        fs::write(bundle.join(DTB_NAME), packaged_dtb).expect("write dtb");
        fs::write(bundle.join("config"), CONFIG).expect("write config");
        fs::write(bundle.join("artifacts.json"), b"{}").expect("write artifacts.json");

        let receipt = json!({
            "verified": true,
            "sha256": {
                "Image": Sha256Digest::of(&image).to_string(),
                "Image.gz": Sha256Digest::of(&gzip).to_string(),
                DTB_NAME: Sha256Digest::of(packaged_dtb).to_string(),
                "config": Sha256Digest::of(CONFIG).to_string(),
            }
        });
        let audit = root.join("audit-do-not-echo.json");
        fs::write(
            &audit,
            serde_json::to_vec(&receipt).expect("serialize audit"),
        )
        .expect("write audit");

        let init_bytes = synthetic_elf();
        let init = root.join("init-do-not-echo");
        fs::write(&init, &init_bytes).expect("write init");
        let init_sha = Sha256Digest::of(&init_bytes).to_string();

        let boot_image = root.join("boot.img");
        run(Options {
            kernel_bundle: bundle.clone(),
            kernel_audit: audit.clone(),
            init: init.clone(),
            init_sha256: init_sha.clone(),
            kernel_format: KernelFormat::Raw,
            layout: None,
            phoenix_stock_header: false,
            cmdline: boot_image::DEFAULT_ARGS.to_string(),
            action: Action::Pack {
                output: boot_image.clone(),
            },
        })
        .expect("pack synthetic boot.img");

        let raw_boot = fs::read(&boot_image).expect("read packed boot.img");
        let ramdisk_len = u64::from(u32::from_le_bytes(
            raw_boot[16..20].try_into().expect("ramdisk size field"),
        ));

        Self {
            _dir: dir,
            root,
            bundle,
            audit,
            init,
            init_sha,
            boot_image,
            ramdisk_len,
        }
    }

    fn verify_cli(&self, extra: &[&str]) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_boot-image"));
        cmd.arg("verify")
            .arg("--kernel-bundle")
            .arg(&self.bundle)
            .arg("--kernel-audit")
            .arg(&self.audit)
            .arg("--init")
            .arg(&self.init)
            .arg("--init-sha256")
            .arg(&self.init_sha)
            .arg("--boot-image")
            .arg(&self.boot_image)
            .args(extra);
        cmd.output().expect("run boot-image CLI")
    }
}

fn assert_refused(out: &Output, expected_substring: &str) {
    assert!(!out.status.success(), "expected failure, got success");
    assert!(
        out.stdout.is_empty(),
        "stdout must be empty on refusal: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(expected_substring),
        "expected `{expected_substring}` in stderr, got `{stderr}`"
    );
    assert!(
        !stderr.contains("do-not-echo"),
        "private path/value leaked in stderr: `{stderr}`"
    );
}

#[test]
fn phoenix_heap_header_collision() {
    let base = 0x8000_0000u64;
    let mut spec = TreeSpec {
        heap: true,
        ..TreeSpec::packaged()
    };
    let stage = TestStage::new(&spec.build());
    let rd = base + 0x0100_0000;
    let end = rd + stage.ramdisk_len;
    let dt = base + 0x0200_0000;
    spec.include_chosen = true;
    spec.chosen_initrd = Some((rd.to_be_bytes().to_vec(), end.to_be_bytes().to_vec()));
    spec.banks = vec![(base, 0x0400_0000)];
    let tree = stage.root.join("final.dtb");
    let evidence = stage.root.join("ranges.json");
    let verify = |spec: &TreeSpec, header: u64, length: u64, valid: bool| {
        let mut spec = spec.clone();
        spec.memreserves = vec![(header, length)];
        let &(last, size) = spec.banks.last().unwrap();
        let bytes = spec.build();
        // These cases use a single continuous exclusion including the header.
        let reserved_end = spec
            .static_reserved
            .iter()
            .map(|&(addr, size)| addr + size)
            .fold(header + length, u64::max);
        let ranges = json!({
            "kernel_addr": base + 0x80000,
            "ramdisk_span": [rd, end],
            "dtb_span": [dt, dt + bytes.len() as u64],
            "ram_banks": [[base, last + size]],
            "reserved_ranges": [[header, reserved_end]],
        });
        fs::write(&evidence, ranges.to_string()).unwrap();
        fs::write(&tree, bytes).unwrap();
        let ev = evidence.to_str().unwrap();
        assert!(
            stage
                .verify_cli(&["--handoff-evidence", ev])
                .status
                .success()
        );
        let out = stage.verify_cli(&[
            "--handoff-evidence",
            ev,
            "--handoff-dtb",
            tree.to_str().unwrap(),
        ]);
        if !valid {
            assert_refused(
                &out,
                "dynamic allocation may overlap header-only reservation",
            );
            return;
        }
        assert!(out.status.success(), "{out:?}");
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(
            report["handoff_comparison"]["physical_handoff_verified"],
            false
        );
        assert_eq!(
            report["handoff_comparison"]["final_dtb"]["dynamic_reservations"],
            1
        );
    };
    // [0x83400000, 0x84000000) is a whole eligible placement.
    verify(&spec, 0x8390_0000, 0x2000, false);
    // A top-down candidate below the exclusive 0xffffffff limit.
    spec.banks = vec![(base, 0x8000_0000)];
    verify(&spec, 0xff80_0000, 0x1000, false);
    verify(&spec, 0xffc0_0000, 0x1000, true);
    // An earlier ordinary reservation blocks the entire overlapping no-map
    // child, exposing the first page to [0xff000000, 0xffc00000).
    let mut ordered = spec.clone();
    ordered.ordinary = Some(0xffc0_0000);
    ordered.static_reserved = vec![(0xffc0_0000, 0x1000), (0xff80_0000, 0x401000)];
    verify(&ordered, 0xff80_0000, 0x1000, false);
    ordered.static_reserved.reverse();
    verify(&ordered, 0xff80_0000, 0x1000, true);
    ordered.static_reserved.reverse();
    ordered.static_reserved[1].1 = 0x400000; // touching only
    verify(&ordered, 0xff80_0000, 0x1000, true);
    ordered.static_reserved[1].1 = 0x3ff000; // disjoint, one-page gap cannot fit the heap
    verify(&ordered, 0xff80_0000, 0x400000, true);
    ordered.ordinary = Some(0xff80_0000);
    ordered.static_reserved.reverse();
    ordered.static_reserved[0].1 = 0x401000;
    verify(&ordered, 0xff80_0000, 0x1000, true); // ordinary coverage survives
    // The whole candidate spans adjacent bank tuples.
    spec.banks = vec![(base, 0x0380_0000), (0x8380_0000, 0x0080_0000)];
    verify(&spec, 0x8390_0000, 0x2000, false);
    let header = 0x833f_f000;
    spec.disabled_reserved = Some((header, 0x2000));
    verify(&spec, header, 0x2000, false);
    spec.static_reserved = vec![(header, 0x1000)];
    verify(&spec, header, 0x2000, false);
    spec.static_reserved.push((header + 0x1000, 0x1000));
    spec.single_child = true;
    verify(&spec, header, 0x2000, false);
    spec.single_child = false;
    verify(&spec, header, 0x2000, true);
}

#[test]
fn direct_cli_handoff_dtb_consistency_and_controls() {
    let base: u64 = 1 << 32;
    let packaged = {
        let mut spec = TreeSpec::packaged();
        spec.static_reserved = vec![(base + 0x0080_0000, 0x1000)];
        spec.build()
    };
    let stage = TestStage::new(&packaged);
    let rd_start = base + 0x0100_0010;
    let rd_end = rd_start + stage.ramdisk_len;

    let mut final_spec = TreeSpec::packaged();
    final_spec.include_chosen = true;
    final_spec.chosen_bootargs = Some(b"rdinit=/init debugfs=off loglevel=7\0".to_vec());
    final_spec.chosen_initrd = Some((
        rd_start.to_be_bytes().to_vec(),
        rd_end.to_be_bytes().to_vec(),
    ));
    final_spec.banks = vec![(base, 0x0010_0000), (base + 0x0010_0000, 0x0230_0000)];
    final_spec.memreserves = vec![(base + 0x0090_0000, 0x1000)];
    final_spec.static_reserved = vec![(base + 0x0080_0000, 0x1000), (base + 0x00a0_0000, 0x2000)];
    final_spec.disabled_reserved = Some((0xb000_0000, 0x0010_0000));
    final_spec.dynamic_size = Some(0x0020_0000);

    let final_bytes = final_spec.build();
    assert_ne!(
        final_bytes.len(),
        packaged.len(),
        "final DTB length should differ from packaged DTB length"
    );
    let dt_start = base + 0x01ff_fff8;
    let dt_end = dt_start + final_bytes.len() as u64;

    let final_dtb_path = stage.root.join("final-do-not-echo.dtb");
    fs::write(&final_dtb_path, &final_bytes).expect("write final dtb");
    let evidence_path = stage.root.join("evidence-do-not-echo.json");
    let evidence = json!({
        "kernel_addr": base + 0x0008_0000,
        "ramdisk_span": [rd_start, rd_end],
        "dtb_span": [dt_start, dt_end],
        "ram_banks": [[base, base + 0x0240_0000]],
        "reserved_ranges": [
            [base + 0x0080_0000, base + 0x0080_1000],
            [base + 0x0090_0000, base + 0x0090_1000],
            [base + 0x00a0_0000, base + 0x00a0_2000],
        ],
    });
    fs::write(
        &evidence_path,
        serde_json::to_vec(&evidence).expect("serialize evidence"),
    )
    .expect("write evidence");

    let ev_str = evidence_path.to_str().expect("utf8 path");
    let dtb_str = final_dtb_path.to_str().expect("utf8 path");

    // 1. JSON-only mode preserves existing kind and omits `final_dtb`.
    let json_only = stage.verify_cli(&["--handoff-evidence", ev_str]);
    assert!(json_only.status.success(), "{:?}", json_only);
    let json_only_report: Value = serde_json::from_slice(&json_only.stdout).expect("parse report");
    assert_eq!(
        json_only_report["handoff_comparison"]["kind"],
        "caller-supplied-range-comparison"
    );
    assert!(
        json_only_report["handoff_comparison"]
            .get("final_dtb")
            .is_none()
    );
    assert_eq!(
        json_only_report["handoff_comparison"]["physical_handoff_verified"],
        false
    );

    // 2. Paired `--handoff-evidence` + `--handoff-dtb` succeeds with consistency-only report.
    let ok = stage.verify_cli(&["--handoff-evidence", ev_str, "--handoff-dtb", dtb_str]);
    assert!(
        ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let ok_text = String::from_utf8_lossy(&ok.stdout);
    assert!(!ok_text.contains("do-not-echo"));
    let report: Value = serde_json::from_slice(&ok.stdout).expect("parse report");
    let hc = &report["handoff_comparison"];
    assert_eq!(hc["kind"], "caller-supplied-final-dtb-consistency");
    assert_eq!(hc["physical_handoff_verified"], false);
    assert_eq!(
        hc["dtb_mapping_interval_end_exclusive"],
        json!([base + 0x01e0_0000, base + 0x0220_0000])
    );
    assert_eq!(
        hc["ramdisk_page_interval_end_exclusive"],
        json!([base + 0x0100_0000, base + 0x0100_1000])
    );
    assert_eq!(
        hc["final_dtb"],
        json!({
            "consistency_only": true,
            "dtb_bytes": final_bytes.len(),
            "ram_banks": 2,
            "memreserve_entries": 1,
            "static_reserved_memory_entries": 2,
            "dynamic_reservations": 1,
            "chosen_bootargs_present": true,
            "physical_handoff_verified": false,
        })
    );

    // 3. Incompatible CLI flags fail cleanly without leaking paths.
    let extract_dir = stage.root.join("extract-do-not-echo");
    let extract_str = extract_dir.to_str().expect("utf8 path");
    assert_refused(
        &stage.verify_cli(&["--handoff-dtb", dtb_str]),
        "invalid arguments",
    );
    assert_refused(
        &stage.verify_cli(&[
            "--handoff-evidence",
            ev_str,
            "--handoff-dtb",
            dtb_str,
            "--extract-to",
            extract_str,
        ]),
        "invalid arguments",
    );
    assert!(!extract_dir.exists());

    let pack_out = stage.root.join("never-packed-do-not-echo.img");
    let pack_with_dtb = Command::new(env!("CARGO_BIN_EXE_boot-image"))
        .args([
            "pack",
            "--kernel-bundle",
            stage.bundle.to_str().expect("utf8"),
            "--kernel-audit",
            stage.audit.to_str().expect("utf8"),
            "--init",
            stage.init.to_str().expect("utf8"),
            "--init-sha256",
            &stage.init_sha,
            "--output",
            pack_out.to_str().expect("utf8"),
            "--handoff-dtb",
            dtb_str,
        ])
        .output()
        .expect("run pack with --handoff-dtb");
    assert_refused(&pack_with_dtb, "invalid arguments");
    assert!(!pack_out.exists());

    // 4. Direct bridge refuses `handoff_dtb` without `handoff_evidence` via HANDOFF_DTB_FLAGS.
    let receipt_bytes: Value =
        serde_json::from_slice(&fs::read(&stage.audit).expect("read audit")).expect("json");
    let bridge_req = json!({
        "protocol": "frico.boot-image.bridge.v1",
        "kernel_bundle": stage.bundle.as_os_str().as_encoded_bytes(),
        "receipt": receipt_bytes,
        "init": stage.init.as_os_str().as_encoded_bytes(),
        "init_sha256": stage.init_sha,
        "kernel_format": "raw",
        "layout": null,
        "cmdline": boot_image::DEFAULT_ARGS,
        "action": {
            "mode": "verify",
            "boot_image": stage.boot_image.as_os_str().as_encoded_bytes(),
            "extract_to": null,
            "handoff_evidence": null,
            "handoff_dtb": final_dtb_path.as_os_str().as_encoded_bytes(),
        }
    });
    let mut child = Command::new(env!("CARGO_BIN_EXE_boot-image"))
        .arg("python-v1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn python-v1");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(&serde_json::to_vec(&bridge_req).expect("serialize req"))
        .expect("write req");
    let bridge_out = child.wait_with_output().expect("wait python-v1");
    assert!(!bridge_out.status.success());
    assert!(bridge_out.stderr.is_empty());
    let bridge_reply: Value = serde_json::from_slice(&bridge_out.stdout).expect("bridge json");
    assert_eq!(bridge_reply["stop_code"], "HANDOFF_DTB_FLAGS");

    // 5. File boundary refusals: symlink, missing, truncated, trailing bytes.
    let link_path = stage.root.join("link-do-not-echo.dtb");
    symlink(&final_dtb_path, &link_path).expect("symlink dtb");
    assert_refused(
        &stage.verify_cli(&[
            "--handoff-evidence",
            ev_str,
            "--handoff-dtb",
            link_path.to_str().expect("utf8"),
        ]),
        "expected a bounded nonempty regular file",
    );
    let missing_path = stage.root.join("missing-do-not-echo.dtb");
    assert_refused(
        &stage.verify_cli(&[
            "--handoff-evidence",
            ev_str,
            "--handoff-dtb",
            missing_path.to_str().expect("utf8"),
        ]),
        "handoff DTB: expected a readable bounded regular file",
    );

    let bad_path = stage.root.join("mutant-do-not-echo.dtb");
    let bad_str = bad_path.to_str().expect("utf8");
    fs::write(&bad_path, &final_bytes[..final_bytes.len() - 4]).expect("write truncated");
    assert_refused(
        &stage.verify_cli(&["--handoff-evidence", ev_str, "--handoff-dtb", bad_str]),
        "handoff DTB: expected one complete v17 FDT",
    );
    let mut trailing = final_bytes.clone();
    trailing.extend_from_slice(&[0u8; 4]);
    fs::write(&bad_path, &trailing).expect("write trailing");
    assert_refused(
        &stage.verify_cli(&["--handoff-evidence", ev_str, "--handoff-dtb", bad_str]),
        "handoff DTB: expected one complete v17 FDT",
    );

    // 6. Semantic refusals: byte length mismatch, remapped exclusions, dropped packaged
    // reservation, payload-owned reservation, mapped padding collision, enabled UFS, bad bootargs.
    let mut wrong_len_ev = evidence.clone();
    wrong_len_ev["dtb_span"] = json!([dt_start, dt_end + 4]);
    let wrong_len_path = stage.root.join("wrong-len-do-not-echo.json");
    fs::write(
        &wrong_len_path,
        serde_json::to_vec(&wrong_len_ev).expect("json"),
    )
    .expect("write");
    assert_refused(
        &stage.verify_cli(&[
            "--handoff-evidence",
            wrong_len_path.to_str().expect("utf8"),
            "--handoff-dtb",
            dtb_str,
        ]),
        "handoff DTB: final DTB length does not match evidence dtb_span",
    );

    const USB_ERROR: &str =
        "handoff DTB: required Phoenix USB2 controller or PHY is missing or changed";
    const THERMAL_ERROR: &str =
        "handoff DTB: required Phoenix thermal declarations are missing or changed";
    for (mutated, expected_err) in [
        (
            TreeSpec {
                single_child: true,
                ..final_spec.clone()
            },
            "dynamic allocation may overlap header-only reservation",
        ),
        (
            TreeSpec {
                first_input: None,
                ..final_spec.clone()
            },
            THERMAL_ERROR,
        ),
        (
            TreeSpec {
                first_input: Some(7),
                ..final_spec.clone()
            },
            THERMAL_ERROR,
        ),
        (
            TreeSpec {
                usb_phys: b"\0\0\0\x01",
                ..final_spec.clone()
            },
            USB_ERROR,
        ),
        (
            TreeSpec {
                usb_phys: b"\0\0\0\xc8\0",
                ..final_spec.clone()
            },
            USB_ERROR,
        ),
        (
            TreeSpec {
                phy_alias: Some(201),
                ..final_spec.clone()
            },
            USB_ERROR,
        ),
        (
            TreeSpec {
                utmi: None,
                ..final_spec.clone()
            },
            "handoff DTB: required Phoenix USB wrapper is missing or changed",
        ),
        (
            TreeSpec {
                utmi: None,
                child_utmi: true,
                ..final_spec.clone()
            },
            "handoff DTB: required Phoenix USB wrapper is missing or changed",
        ),
        (
            TreeSpec {
                utmi: Some(b"\0"),
                ..final_spec.clone()
            },
            "handoff DTB: required Phoenix USB wrapper is missing or changed",
        ),
        (
            {
                let mut s = final_spec.clone();
                s.reserved_ranges_prop = Some(tuples_2x2(&[(0, 0x1000)]));
                s
            },
            "handoff DTB: unsupported reserved-memory structure or address mapping",
        ),
        (
            {
                let mut s = final_spec.clone();
                s.memreserves.push((dt_start, final_bytes.len() as u64));
                s
            },
            "handoff DTB: boot footprint overlaps final DTB static reservation",
        ),
        (
            {
                let mut s = final_spec.clone();
                s.memreserves.push((base + 0x0210_0000, 0x1000));
                s
            },
            "handoff DTB: boot footprint overlaps final DTB static reservation",
        ),
        (
            {
                let mut s = final_spec.clone();
                s.ufs_host_status = b"okay\0".to_vec();
                s
            },
            "handoff DTB: UFS controller and PHY must be explicitly disabled",
        ),
        (
            {
                let mut s = final_spec.clone();
                s.chosen_bootargs =
                    Some(b"rdinit=/init debugfs=off root=/dev/do-not-echo\0".to_vec());
                s
            },
            "handoff DTB: invalid or disallowed /chosen bootargs",
        ),
        (
            {
                let mut s = final_spec.clone();
                s.memory_extra = Some((
                    b"linux,usable-memory".to_vec(),
                    tuples_2x2(&[(base, 0x0240_0000)]),
                ));
                s
            },
            "handoff DTB: unsupported layout-affecting property",
        ),
        (
            {
                let mut s = final_spec.clone();
                s.root_extra = Some((b"ranges".to_vec(), Vec::new()));
                s
            },
            "handoff DTB: unsupported layout-affecting property",
        ),
    ] {
        let bytes = mutated.build();
        let mut ev = evidence.clone();
        ev["dtb_span"] = json!([dt_start, dt_start + bytes.len() as u64]);
        let ev_mut = stage.root.join("mut-ev-do-not-echo.json");
        fs::write(&ev_mut, serde_json::to_vec(&ev).expect("json")).expect("write");
        fs::write(&bad_path, &bytes).expect("write mutant dtb");
        assert_refused(
            &stage.verify_cli(&[
                "--handoff-evidence",
                ev_mut.to_str().expect("utf8"),
                "--handoff-dtb",
                bad_str,
            ]),
            expected_err,
        );
    }

    // Dropping an active packaged DT static exclusion from BOTH final DTB and evidence is refused.
    let mut dropped_pkg = final_spec.clone();
    dropped_pkg.static_reserved = vec![(base + 0x00a0_0000, 0x2000)];
    let dropped_bytes = dropped_pkg.build();
    let dropped_ev = json!({
        "kernel_addr": base + 0x0008_0000,
        "ramdisk_span": [rd_start, rd_end],
        "dtb_span": [dt_start, dt_start + dropped_bytes.len() as u64],
        "ram_banks": [[base, base + 0x0240_0000]],
        "reserved_ranges": [
            [base + 0x0090_0000, base + 0x0090_1000],
            [base + 0x00a0_0000, base + 0x00a0_2000],
        ],
    });
    let dropped_ev_path = stage.root.join("dropped-ev-do-not-echo.json");
    fs::write(
        &dropped_ev_path,
        serde_json::to_vec(&dropped_ev).expect("json"),
    )
    .expect("write");
    fs::write(&bad_path, &dropped_bytes).expect("write");
    assert_refused(
        &stage.verify_cli(&[
            "--handoff-evidence",
            dropped_ev_path.to_str().expect("utf8"),
            "--handoff-dtb",
            bad_str,
        ]),
        "handoff DTB: final DTB omits a packaged DT static reservation",
    );
}
