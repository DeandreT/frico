// SPDX-License-Identifier: MIT
//! Diskless QEMU helper for the status service's existing export command.
#[allow(dead_code)]
mod fixture {
    include!("../src/main.rs");

    pub fn run() -> io::Result<()> {
        if !fs::read("/sys/firmware/devicetree/base/compatible")?.starts_with(b"linux,dummy-virt\0")
            || !fs::canonicalize("/sys/class/udc/dummy_udc.0")?
                .starts_with("/sys/devices/platform/dummy_udc.0")
        {
            return Err(invalid());
        }
        // SAFETY: the fixture helper owns this process, as in the exporter.
        unsafe { libc::alarm(285) };
        let recipient = RsaPublicKey::from_public_key_der(&fs::read(
            "/capture/overlay/usr/lib/frico/ufs-recipient.der",
        )?)
        .map_err(|_| invalid())?;
        let rows: Vec<_> = ROLES
            .iter()
            .enumerate()
            .map(|(i, role)| Partition {
                disk: "sda".into(),
                index: i as u64 + 1,
                start: 2048 + i as u64 * 8192,
                sectors: 4096 + (i as u64 + 1) * 8,
                dev: format!("8:{}", i + 1),
                node: format!("sda{}", i + 1),
                role: role.to_string(),
            })
            .collect();
        let case = fs::read_to_string("/case")?;
        export(
            Link::new(),
            &recipient,
            &rows,
            |p| {
                if case == "inventory" && p.role == "vbmeta" {
                    return Err(invalid());
                }
                File::open(Path::new("/synthetic").join(&p.role))
            },
            || {
                if case == "changed" {
                    Err(invalid())
                } else {
                    Ok(())
                }
            },
        )
    }
}

fn main() -> std::io::Result<()> {
    fixture::run()
}
