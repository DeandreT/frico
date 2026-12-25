// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//! Focused offline tests for curated Btrfs host admission and updated `foss-compose-boot-v1` wire rules.

use std::fs::{self, File};
use std::io::Cursor;
use std::os::fd::AsFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;

use artifact_integrity::curated_boot::{
    AdmissionError, BASE_ROOT_INDEX_SHA256, BOOT_SERVICES_FILE_CONTENT, BootEvidenceError,
    COMPOSE_BOOT_PINS_BYTES, CURATED_SUBVOLID, CURATED_VOLUME_BYTES, FOSS_COMPOSE_BOOT_PROTOCOL,
    FOSS_COMPOSE_SERVICES_PROTOCOL, TARGET_INDEX_SHA256, TARGET_TREE_SHA256, boot_context_sha256,
    boot_services_digest_sha256, format_compose_boot_pins, inventory_digest_for_test,
    is_static_aarch64_exec, verify_boot_evidence, verify_boot_services_evidence,
    verify_guest_source_bundle, verify_owner_listing, verify_staged_custom_for_test,
};
use artifact_integrity::digest::Sha256Digest;
use tempfile::{TempDir, tempdir};

fn write_file(path: &Path, bytes: &[u8], mode: u32) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn dir_mode(path: &Path, mode: u32) {
    fs::create_dir_all(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn setup_trees() -> (TempDir, (u32, u32), usize, String, usize, String, String) {
    let dir = tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let base = dir.path().join("base-stage/base");
    let target = dir.path().join("target-stage/overlay");
    dir_mode(&base, 0o755);
    dir_mode(&target, 0o755);

    dir_mode(&base.join("usr/lib/systemd"), 0o755);
    write_file(&base.join("usr/lib/systemd/systemd"), b"init-stub", 0o755);
    write_file(&base.join("usr/lib/ld-linux-aarch64.so.1"), b"ld-stub", 0o755);
    symlink("usr/lib", base.join("lib")).unwrap();

    dir_mode(&target.join("usr/share/pico4"), 0o755);
    write_file(
        &target.join("usr/share/pico4/frame-controller-remapping.json"),
        b"{}",
        0o644,
    );

    let meta = fs::metadata(dir.path()).unwrap();
    let owner = (meta.uid(), meta.gid());
    let ws = File::open(dir.path()).unwrap();
    let (bc, bsha, _) =
        inventory_digest_for_test(ws.as_fd(), "base-stage/base", owner, b"base").unwrap();
    let (tc, tsha, ttree) =
        inventory_digest_for_test(ws.as_fd(), "target-stage/overlay", owner, b"target").unwrap();
    (dir, owner, bc, bsha, tc, tsha, ttree)
}

#[test]
fn staged_trees_accept_clean_disjoint_and_recompute_target_tree_hash() {
    let (dir, owner, bc, bsha, tc, tsha, ttree) = setup_trees();
    let ws = File::open(dir.path()).unwrap();
    let index =
        verify_staged_custom_for_test(ws.as_fd(), owner, bc, &bsha, tc, &tsha, &ttree).unwrap();
    let text = std::str::from_utf8(&index).unwrap();
    assert!(text.starts_with("frico-system-base-v1\nprofile=pico4-runtime\n"));
    assert!(text.contains("lib\tsymlink\t0777\t0\t\tusr/lib\n"));
    let init_sha = Sha256Digest::of(b"init-stub").to_hex();
    assert!(text.contains(&format!(
        "usr/lib/systemd/systemd\tfile\t0755\t9\t{init_sha}\t\n"
    )));
    assert!(!text.contains("\n\tdir\t"));

    // Independently check recomputed target tree hash matches Python compute_overlay_tree_sha256 format.
    let leaf_sha = Sha256Digest::of(b"{}").to_hex();
    let expected_tree = Sha256Digest::of(
        format!("usr/share/pico4/frame-controller-remapping.json\tfile\t0644\t{leaf_sha}\n")
            .as_bytes(),
    )
    .to_hex();
    assert_eq!(ttree, expected_tree);
    assert_eq!(
        verify_staged_custom_for_test(ws.as_fd(), owner, bc, &bsha, tc, &tsha, &"0".repeat(64)),
        Err(AdmissionError::Mismatched)
    );
}

#[test]
fn rejects_leaf_overlap_even_when_byte_identical() {
    let (dir, owner, bc, bsha, tc, tsha, ttree) = setup_trees();
    write_file(
        &dir.path().join("target-stage/overlay/usr/lib/systemd/systemd"),
        b"init-stub",
        0o755,
    );
    let ws = File::open(dir.path()).unwrap();
    assert_eq!(
        verify_staged_custom_for_test(ws.as_fd(), owner, bc, &bsha, tc, &tsha, &ttree),
        Err(AdmissionError::Collision)
    );
}

#[test]
fn rejects_symlink_ancestor_collision_in_base() {
    let (dir, owner, bc, bsha, tc, tsha, ttree) = setup_trees();
    write_file(
        &dir.path().join("target-stage/overlay/lib/extra.so"),
        b"x",
        0o644,
    );
    let ws = File::open(dir.path()).unwrap();
    assert_eq!(
        verify_staged_custom_for_test(ws.as_fd(), owner, bc, &bsha, tc, &tsha, &ttree),
        Err(AdmissionError::Collision)
    );
}

#[test]
fn rejects_mode_content_link_setuid_hardlink_and_symlink_root_tampering() {
    {
        let (dir, owner, bc, bsha, tc, tsha, ttree) = setup_trees();
        fs::set_permissions(
            dir.path().join("base-stage/base/usr/lib/systemd/systemd"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        let ws = File::open(dir.path()).unwrap();
        assert_eq!(
            verify_staged_custom_for_test(ws.as_fd(), owner, bc, &bsha, tc, &tsha, &ttree),
            Err(AdmissionError::Mismatched)
        );
    }
    {
        let (dir, owner, bc, bsha, tc, tsha, ttree) = setup_trees();
        write_file(
            &dir.path().join("base-stage/base/usr/lib/systemd/systemd"),
            b"tampered!",
            0o755,
        );
        let ws = File::open(dir.path()).unwrap();
        assert_eq!(
            verify_staged_custom_for_test(ws.as_fd(), owner, bc, &bsha, tc, &tsha, &ttree),
            Err(AdmissionError::Mismatched)
        );
    }
    {
        let (dir, owner, bc, bsha, tc, tsha, ttree) = setup_trees();
        let link = dir.path().join("base-stage/base/lib");
        fs::remove_file(&link).unwrap();
        symlink("usr/lib/systemd", &link).unwrap();
        let ws = File::open(dir.path()).unwrap();
        assert_eq!(
            verify_staged_custom_for_test(ws.as_fd(), owner, bc, &bsha, tc, &tsha, &ttree),
            Err(AdmissionError::Mismatched)
        );
    }
    {
        let (dir, owner, bc, bsha, tc, tsha, ttree) = setup_trees();
        fs::set_permissions(
            dir.path().join("base-stage/base/usr/lib/systemd/systemd"),
            fs::Permissions::from_mode(0o4755),
        )
        .unwrap();
        let ws = File::open(dir.path()).unwrap();
        assert_eq!(
            verify_staged_custom_for_test(ws.as_fd(), owner, bc, &bsha, tc, &tsha, &ttree),
            Err(AdmissionError::Mismatched)
        );
    }
    {
        let (dir, owner, bc, bsha, tc, tsha, ttree) = setup_trees();
        fs::hard_link(
            dir.path().join("base-stage/base/usr/lib/systemd/systemd"),
            dir.path().join("base-stage/base/usr/lib/systemd/systemd.link"),
        )
        .unwrap();
        let ws = File::open(dir.path()).unwrap();
        assert_eq!(
            verify_staged_custom_for_test(ws.as_fd(), owner, bc, &bsha, tc, &tsha, &ttree),
            Err(AdmissionError::Mismatched)
        );
    }
    {
        let (dir, owner, bc, bsha, tc, tsha, ttree) = setup_trees();
        let real = dir.path().join("base-stage/real-base");
        fs::rename(dir.path().join("base-stage/base"), &real).unwrap();
        symlink("real-base", dir.path().join("base-stage/base")).unwrap();
        let ws = File::open(dir.path()).unwrap();
        assert_eq!(
            verify_staged_custom_for_test(ws.as_fd(), owner, bc, &bsha, tc, &tsha, &ttree),
            Err(AdmissionError::Substituted)
        );
    }
}

#[test]
fn guest_source_bundle_matches_reviewed_tree_and_rejects_edits() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
    let meta = fs::metadata(repo).unwrap();
    let owner = (meta.uid(), meta.gid());
    let fd = File::open(repo).unwrap();
    assert_eq!(verify_guest_source_bundle(fd.as_fd(), owner), Ok(()));

    let tmp = tempdir().unwrap();
    dir_mode(&tmp.path().join("vm/compose-boot-init"), 0o755);
    write_file(&tmp.path().join("vm/compose-boot-init/Cargo.toml"), b"bad", 0o644);
    let tfd = File::open(tmp.path()).unwrap();
    let tmeta = fs::metadata(tmp.path()).unwrap();
    assert_eq!(
        verify_guest_source_bundle(tfd.as_fd(), (tmeta.uid(), tmeta.gid())),
        Err(AdmissionError::Mismatched)
    );
}

#[test]
fn disk_owner_listing_accepts_zero_owners_and_rejects_nonzero_or_spoofed_rows() {
    let valid = "\
leaf 123 items 2 free space 1000 generation 5 owner FS_TREE
\titem 0 key (256 INODE_ITEM 0) itemoff 16000 itemsize 160
\t\tgeneration 3 transid 3 size 20 nbytes 0
\t\tblock group 0 mode 40755 links 1 uid 0 gid 0 rdev 0
\titem 1 key (257 INODE_ITEM 0) itemoff 15840 itemsize 160
\t\tgeneration 4 transid 4 size 10 nbytes 10
\t\tblock group 0 mode 100755 links 1 uid 0 gid 0 rdev 0
";
    assert_eq!(verify_owner_listing(Cursor::new(valid), 2), Ok(()));
    assert_eq!(
        verify_owner_listing(Cursor::new(valid), 3),
        Err(AdmissionError::Mismatched)
    );
    assert_eq!(
        verify_owner_listing(Cursor::new(valid.replace("uid 0 gid 0", "uid 1000 gid 0")), 2),
        Err(AdmissionError::Mismatched)
    );
    assert_eq!(
        verify_owner_listing(Cursor::new(valid.replace("uid 0 gid 0", "uid 0 gid 1000")), 2),
        Err(AdmissionError::Mismatched)
    );
    let spoofed = "\
\titem 0 key (256 INODE_ITEM 0) itemoff 16000 itemsize 160
\t\tname foo uid 0 gid 0 rdev 0
\titem 1 key (257 INODE_ITEM 0) itemoff 15840 itemsize 160
\t\tblock group 0 mode 100755 links 1 uid 0 gid 0 rdev 0
";
    assert_eq!(
        verify_owner_listing(Cursor::new(spoofed), 2),
        Err(AdmissionError::Invalid)
    );
    assert_eq!(
        verify_owner_listing(Cursor::new(valid.trim_end_matches('\n')), 2),
        Err(AdmissionError::Invalid)
    );
}

fn minimal_elf(kind: u16, machine: u16, seg_kind: u32, seg_flags: u32, extra_seg: Option<u32>) -> Vec<u8> {
    let mut data = vec![0u8; 0x400];
    let count: u16 = if extra_seg.is_some() { 2 } else { 1 };
    data[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    data[16..18].copy_from_slice(&kind.to_le_bytes());
    data[18..20].copy_from_slice(&machine.to_le_bytes());
    data[20..24].copy_from_slice(&1u32.to_le_bytes());
    data[24..32].copy_from_slice(&0x40_0100u64.to_le_bytes());
    data[32..40].copy_from_slice(&64u64.to_le_bytes());
    data[52..54].copy_from_slice(&64u16.to_le_bytes());
    data[54..56].copy_from_slice(&56u16.to_le_bytes());
    data[56..58].copy_from_slice(&count.to_le_bytes());

    let put_seg = |buf: &mut [u8], off: usize, sk: u32, sf: u32| {
        buf[off..off + 4].copy_from_slice(&sk.to_le_bytes());
        buf[off + 4..off + 8].copy_from_slice(&sf.to_le_bytes());
        buf[off + 8..off + 16].copy_from_slice(&0u64.to_le_bytes());
        buf[off + 16..off + 24].copy_from_slice(&0x40_0000u64.to_le_bytes());
        buf[off + 32..off + 40].copy_from_slice(&0x200u64.to_le_bytes());
        buf[off + 40..off + 48].copy_from_slice(&0x200u64.to_le_bytes());
        buf[off + 48..off + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    };
    put_seg(&mut data, 64, seg_kind, seg_flags);
    if let Some(sk) = extra_seg {
        put_seg(&mut data, 64 + 56, sk, 4);
    }
    data
}

#[test]
fn static_aarch64_elf_check_enforces_abi_and_no_dynamic_segments() {
    assert!(is_static_aarch64_exec(&minimal_elf(2, 183, 1, 5, None)));
    assert!(!is_static_aarch64_exec(&minimal_elf(3, 183, 1, 5, None)));
    assert!(!is_static_aarch64_exec(&minimal_elf(2, 62, 1, 5, None)));
    assert!(!is_static_aarch64_exec(&minimal_elf(2, 183, 1, 4, None)));
    assert!(!is_static_aarch64_exec(&minimal_elf(2, 183, 1, 5, Some(2))));
    assert!(!is_static_aarch64_exec(&minimal_elf(2, 183, 1, 5, Some(3))));
    assert!(!is_static_aarch64_exec(b"not an elf"));
}

#[test]
fn boot_pins_context_and_evidence_bind_path_independent_target_tree() {
    let nonce = "0123456789abcdef0123456789abcdef";
    let vol = Sha256Digest::of(b"volume");
    let wit = Sha256Digest::of(b"witness");

    let pins = format_compose_boot_pins(CURATED_VOLUME_BYTES, &vol, &wit).unwrap();
    assert_eq!(pins.len(), COMPOSE_BOOT_PINS_BYTES);
    assert_eq!(
        pins,
        format!(
            "foss-compose-boot-v1\nvolume_length={CURATED_VOLUME_BYTES}\nvolume_sha256={}\nwitness_sha256={}\n",
            vol.to_hex(),
            wit.to_hex()
        )
    );
    assert_eq!(
        format_compose_boot_pins(CURATED_VOLUME_BYTES + 1, &vol, &wit),
        Err(AdmissionError::Mismatched)
    );

    assert_eq!(
        TARGET_TREE_SHA256,
        "12dd48d354f98bdedd6e21c71992a7bbaf93528a5db2017a7f0fd14d04f7ffe4"
    );
    let ctx = boot_context_sha256(nonce, &vol, &wit).unwrap();
    let expected_preimage = format!(
        "{FOSS_COMPOSE_BOOT_PROTOCOL}\n{nonce}\n{CURATED_VOLUME_BYTES}\n{CURATED_SUBVOLID}\n{}\n{BASE_ROOT_INDEX_SHA256}\n{TARGET_TREE_SHA256}\n{TARGET_INDEX_SHA256}\n{}\n",
        vol.to_hex(),
        wit.to_hex()
    );
    assert_eq!(ctx, Sha256Digest::of(expected_preimage.as_bytes()));

    // Ensure stale path-dependent outer prototype manifest hash is not bound into line 7.
    let stale_preimage = expected_preimage.replace(
        TARGET_TREE_SHA256,
        "7cb3c0297252e1d5ff3c88112b0d3fab6db579b8b525a88a19242ae6dee0d050",
    );
    assert_ne!(ctx, Sha256Digest::of(stale_preimage.as_bytes()));

    let other_ctx = boot_context_sha256("fedcba9876543210fedcba9876543210", &vol, &wit).unwrap();
    assert_ne!(ctx, other_ctx);
    assert_eq!(
        boot_context_sha256("UPPERCASE_INVALID", &vol, &wit),
        Err(AdmissionError::Invalid)
    );

    let ok_console = format!(
        "[    0.100000] Booting Linux\r\n\
         FRICO_COMPOSE_BOOT {nonce} handoff {}\r\n\
         [    1.200000] systemd[1]: Started witness\r\n\
         FRICO_COMPOSE_BOOT {nonce} pass {}\r\n\
         [    2.345678] reboot: Power down\r\n",
        ctx.to_hex(),
        ctx.to_hex()
    );
    assert_eq!(verify_boot_evidence(nonce, &ctx, ok_console.as_bytes()), Ok(()));

    let bad_handoff = ok_console.replacen(&ctx.to_hex(), &other_ctx.to_hex(), 1);
    assert_eq!(
        verify_boot_evidence(nonce, &ctx, bad_handoff.as_bytes()),
        Err(BootEvidenceError::ContextMismatch)
    );

    let guest_fail = format!(
        "FRICO_COMPOSE_BOOT {nonce} handoff {}\n\
         FRICO_COMPOSE_BOOT {nonce} fail witness_missing\n\
         reboot: Power down\n",
        ctx.to_hex()
    );
    assert_eq!(
        verify_boot_evidence(nonce, &ctx, guest_fail.as_bytes()),
        Err(BootEvidenceError::GuestFailed("witness_missing".to_owned()))
    );

    let no_handoff = format!(
        "FRICO_COMPOSE_BOOT {nonce} pass {}\nreboot: Power down\n",
        ctx.to_hex()
    );
    assert_eq!(
        verify_boot_evidence(nonce, &ctx, no_handoff.as_bytes()),
        Err(BootEvidenceError::InvalidEvidence)
    );

    let no_pass = format!(
        "FRICO_COMPOSE_BOOT {nonce} handoff {}\nreboot: Power down\n",
        ctx.to_hex()
    );
    assert_eq!(
        verify_boot_evidence(nonce, &ctx, no_pass.as_bytes()),
        Err(BootEvidenceError::Incomplete)
    );

    let no_poweroff = format!(
        "FRICO_COMPOSE_BOOT {nonce} handoff {}\nFRICO_COMPOSE_BOOT {nonce} pass {}\n",
        ctx.to_hex(),
        ctx.to_hex()
    );
    assert_eq!(
        verify_boot_evidence(nonce, &ctx, no_poweroff.as_bytes()),
        Err(BootEvidenceError::UncleanShutdown)
    );

    let stray = format!("{ok_console}FRICO_COMPOSE_BOOT {nonce} pass {}\n", ctx.to_hex());
    assert_eq!(
        verify_boot_evidence(nonce, &ctx, stray.as_bytes()),
        Err(BootEvidenceError::InvalidEvidence)
    );
}

#[test]
fn boot_services_digest_and_evidence_enforce_order_and_reject_cross_mode_or_downgrade() {
    assert_eq!(FOSS_COMPOSE_SERVICES_PROTOCOL, "foss-compose-services-v1");
    assert_eq!(BOOT_SERVICES_FILE_CONTENT, b"foss-compose-services-v1\n");

    let nonce = "0123456789abcdef0123456789abcdef";
    let vol = Sha256Digest::of(b"volume");
    let wit = Sha256Digest::of(b"witness");
    let ctx = boot_context_sha256(nonce, &vol, &wit).unwrap();
    let other_ctx = boot_context_sha256("fedcba9876543210fedcba9876543210", &vol, &wit).unwrap();

    // Exact 9-line LF-terminated ASCII preimage without commas or extra whitespace.
    let expected_svc_preimage = format!(
        "foss-compose-services-v1\n{}\nsysusers\nldconfig\ndbus-broker\nlogind\nsystemd1-architecture\nlogin1-idle-hint\ntarget-loader\n",
        ctx.to_hex(),
    );
    assert_eq!(expected_svc_preimage.lines().count(), 9);
    let svc = boot_services_digest_sha256(&ctx);
    assert_eq!(svc, Sha256Digest::of(expected_svc_preimage.as_bytes()));
    assert_ne!(svc, ctx);
    assert_ne!(svc, boot_services_digest_sha256(&other_ctx));

    let services_console = format!(
        "[    0.100000] Booting Linux\r\n\
         FRICO_COMPOSE_BOOT {nonce} handoff {}\r\n\
         [    1.200000] systemd[1]: Reached target\r\n\
         FRICO_COMPOSE_BOOT {nonce} services {}\r\n\
         FRICO_COMPOSE_BOOT {nonce} pass {}\r\n\
         [    3.456789] reboot: Power down\r\n",
        ctx.to_hex(),
        svc.to_hex(),
        ctx.to_hex(),
    );
    assert_eq!(
        verify_boot_services_evidence(nonce, &ctx, services_console.as_bytes()),
        Ok(())
    );

    // Cross-mode confusion: minimal boot MUST reject any services marker.
    assert_eq!(
        verify_boot_evidence(nonce, &ctx, services_console.as_bytes()),
        Err(BootEvidenceError::InvalidEvidence)
    );

    // Downgrade attempt: boot-services MUST reject minimal console lacking services marker.
    let minimal_console = format!(
        "FRICO_COMPOSE_BOOT {nonce} handoff {}\n\
         FRICO_COMPOSE_BOOT {nonce} pass {}\n\
         reboot: Power down\n",
        ctx.to_hex(),
        ctx.to_hex(),
    );
    assert_eq!(
        verify_boot_evidence(nonce, &ctx, minimal_console.as_bytes()),
        Ok(())
    );
    assert_eq!(
        verify_boot_services_evidence(nonce, &ctx, minimal_console.as_bytes()),
        Err(BootEvidenceError::InvalidEvidence)
    );

    // Services marker carrying context digest instead of services digest -> ContextMismatch.
    let wrong_svc_digest = format!(
        "FRICO_COMPOSE_BOOT {nonce} handoff {}\n\
         FRICO_COMPOSE_BOOT {nonce} services {}\n\
         FRICO_COMPOSE_BOOT {nonce} pass {}\n\
         reboot: Power down\n",
        ctx.to_hex(),
        ctx.to_hex(),
        ctx.to_hex(),
    );
    assert_eq!(
        verify_boot_services_evidence(nonce, &ctx, wrong_svc_digest.as_bytes()),
        Err(BootEvidenceError::ContextMismatch)
    );

    // Ordering violations, duplicate services, prefix-polluted line, malformed digest -> InvalidEvidence.
    let invalid_cases = [
        // services before handoff
        format!(
            "FRICO_COMPOSE_BOOT {nonce} services {}\n\
             FRICO_COMPOSE_BOOT {nonce} handoff {}\n\
             FRICO_COMPOSE_BOOT {nonce} pass {}\n\
             reboot: Power down\n",
            svc.to_hex(),
            ctx.to_hex(),
            ctx.to_hex(),
        ),
        // services after pass
        format!(
            "FRICO_COMPOSE_BOOT {nonce} handoff {}\n\
             FRICO_COMPOSE_BOOT {nonce} pass {}\n\
             FRICO_COMPOSE_BOOT {nonce} services {}\n\
             reboot: Power down\n",
            ctx.to_hex(),
            ctx.to_hex(),
            svc.to_hex(),
        ),
        // duplicate services
        format!(
            "FRICO_COMPOSE_BOOT {nonce} handoff {}\n\
             FRICO_COMPOSE_BOOT {nonce} services {}\n\
             FRICO_COMPOSE_BOOT {nonce} services {}\n\
             FRICO_COMPOSE_BOOT {nonce} pass {}\n\
             reboot: Power down\n",
            ctx.to_hex(),
            svc.to_hex(),
            svc.to_hex(),
            ctx.to_hex(),
        ),
        // prefix-polluted line (safe refusal policy retained)
        format!(
            "FRICO_COMPOSE_BOOT {nonce} handoff {}\n\
             [  1.234] FRICO_COMPOSE_BOOT {nonce} services {}\n\
             FRICO_COMPOSE_BOOT {nonce} pass {}\n\
             reboot: Power down\n",
            ctx.to_hex(),
            svc.to_hex(),
            ctx.to_hex(),
        ),
        // uppercase hex digest
        format!(
            "FRICO_COMPOSE_BOOT {nonce} handoff {}\n\
             FRICO_COMPOSE_BOOT {nonce} services {}\n\
             FRICO_COMPOSE_BOOT {nonce} pass {}\n\
             reboot: Power down\n",
            ctx.to_hex(),
            svc.to_hex().to_uppercase(),
            ctx.to_hex(),
        ),
    ];
    for case in &invalid_cases {
        assert_eq!(
            verify_boot_services_evidence(nonce, &ctx, case.as_bytes()),
            Err(BootEvidenceError::InvalidEvidence)
        );
    }

    // Missing pass after services -> Incomplete.
    let no_pass = format!(
        "FRICO_COMPOSE_BOOT {nonce} handoff {}\n\
         FRICO_COMPOSE_BOOT {nonce} services {}\n\
         reboot: Power down\n",
        ctx.to_hex(),
        svc.to_hex(),
    );
    assert_eq!(
        verify_boot_services_evidence(nonce, &ctx, no_pass.as_bytes()),
        Err(BootEvidenceError::Incomplete)
    );

    // Missing poweroff after pass -> UncleanShutdown.
    let no_poweroff = format!(
        "FRICO_COMPOSE_BOOT {nonce} handoff {}\n\
         FRICO_COMPOSE_BOOT {nonce} services {}\n\
         FRICO_COMPOSE_BOOT {nonce} pass {}\n",
        ctx.to_hex(),
        svc.to_hex(),
        ctx.to_hex(),
    );
    assert_eq!(
        verify_boot_services_evidence(nonce, &ctx, no_poweroff.as_bytes()),
        Err(BootEvidenceError::UncleanShutdown)
    );

    // Explicit fail token preserved in services mode.
    let fail_console = format!(
        "FRICO_COMPOSE_BOOT {nonce} handoff {}\n\
         FRICO_COMPOSE_BOOT {nonce} fail dbus_broker\n\
         reboot: Power down\n",
        ctx.to_hex(),
    );
    assert_eq!(
        verify_boot_services_evidence(nonce, &ctx, fail_console.as_bytes()),
        Err(BootEvidenceError::GuestFailed("dbus_broker".to_owned()))
    );
}
