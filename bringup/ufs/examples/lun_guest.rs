// SPDX-License-Identifier: MIT
//! Private QEMU fixture. No paths, payloads or plans are accepted from a peer.
use std::os::fd::AsRawFd;

include!("lun/shared.rs");

fn apply(host: &Path, rows: &[Partition], raw: &[u8], data: &[u8]) -> io::Result<()> {
    let plan = Plan::parse(raw)?;
    let (p, state) = plan.select(rows)?;
    if plan.boot {
        plan.check_state(&open_checked(state, File::options().read(true))?)?;
    }
    let mut disk = open_checked(p, File::options().read(true).write(true))?;
    plan.check_context(rows, &disk)?;
    require(
        inventory::partitions(Path::new("/sys"), host)? == rows,
        "changed inventory",
    )?;
    plan.deliver(&mut disk, |offset, chunk| {
        require(
            offset == 0 && data.len() == chunk.len(),
            "unexpected fixture chunk",
        )?;
        chunk.copy_from_slice(data);
        Ok(())
    })?;
    disk.sync_all()?;
    // SAFETY: BLKFLSBUF on the checked exclusive guest partition, no pointer.
    if unsafe { libc::ioctl(disk.as_raw_fd(), 0x1261, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    plan.verify(&mut disk)
}

fn main() -> io::Result<()> {
    let host = controller()?;
    let rows = discover(&host, false)?;
    let original = exporter::capture(&rows)?;
    require(
        original.iter().map(|v| v[0]).eq([5, 2, 3, 4]),
        "wrong export roles",
    )?;
    println!("PCI UFS: six 4K LUNs, checked export and sector scaling");
    let mut state = [0x33; 4096];
    state[1080..1082].copy_from_slice(&[0x53, 0xef]);
    state[1128..1144].fill(0x42);
    let boot = [0x77; 8192];
    let install = vector(&rows, true, &boot, None)?;
    let plan = Plan::parse(&install)?;
    let (_, userdata) = plan.select(&rows)?;
    require(
        plan.check_state(&open_checked(userdata, File::options().read(true))?)
            .is_err(),
        "accepted unstaged state",
    )?;
    apply(&host, &rows, &vector(&rows, false, &state, None)?, &state)?;
    apply(&host, &rows, &install, &boot)?;
    let mut expected = original.clone();
    expected[0][..boot.len()].copy_from_slice(&boot);
    require(
        exporter::capture(&rows)? == expected,
        "post-install capture or tail",
    )?;
    let restore = vector(&rows, true, &original[0], Some(&expected))?;
    let mut bad = restore.clone();
    *bad.last_mut().unwrap() ^= 1;
    let (target, _) = plan.select(&rows)?;
    require(
        Plan::parse(&bad)?
            .check_context(&rows, &open_checked(target, File::options().read(true))?)
            .is_err(),
        "accepted wrong vbmeta",
    )?;
    apply(&host, &rows, &restore, &original[0])?;
    require(
        exporter::capture(&rows)? == original,
        "boot return mismatch",
    )?;
    println!("PCI UFS: staged state, paired boot, rejected wrong context, restored whole boot");
    Ok(())
}
