// SPDX-License-Identifier: MIT
// Only these QEMU examples compile the source with a 2 MiB extent. The
// library has its own fixed constant and exposes no size or discovery hook.
const SECTORS: u64 = 4096;

// sd probes asynchronously. Resolve only the disk-letter permutation from
// SCSI; partition labels, offsets and lengths come from the fixture plan.
fn fixture_layout(host: &Path) -> io::Result<Vec<u8>> {
    let mut order = String::new();
    let mut layout = String::new();
    for letter in 'a'..='f' {
        let device = fs::canonicalize(format!("/sys/block/sd{letter}/device"))?;
        let lun = device
            .file_name()
            .and_then(|s| s.to_str())
            .and_then(|s| s.rsplit(':').next()?.parse::<usize>().ok())
            .filter(|&n| n < ROLES.len())
            .ok_or_else(inventory::invalid)?;
        let digit = char::from(b'0' + lun as u8);
        require(
            device.starts_with(host) && !order.contains(digit),
            "invalid fixture LUN",
        )?;
        order.push(digit);
        layout.push_str(&format!("sd{letter} 1 2048 4096 {}\n", ROLES[lun]));
    }
    println!("PRESERVE luns {order}");
    Ok(layout.into_bytes())
}

#[allow(dead_code)]
#[path = "../../src/inventory.rs"]
mod inventory;
#[allow(dead_code)]
#[path = "../../src/source.rs"]
mod source;
#[allow(dead_code)]
#[path = "../../src/wire.rs"]
mod wire;

fn claim(p: &Partition) -> io::Result<File> {
    open_checked(p, File::options().read(true))
}

fn busy<T>(result: io::Result<T>) -> io::Result<()> {
    require(
        result.err().and_then(|e| e.raw_os_error()) == Some(libc::EBUSY),
        "expected conflicting claim",
    )
}
