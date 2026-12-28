// SPDX-License-Identifier: MIT
fn select(rows: &[Partition]) -> io::Result<&Partition> {
    // Regenerate layout even for malformed rows so the role and overlap
    // controls reach the selector rather than failing a stale layout hash.
    let plan = Plan::parse(&vector(rows, false, &[0; 4096], None)?)?;
    Ok(plan.select(rows)?.0)
}

fn claim(p: &Partition) -> io::Result<File> {
    open_checked(p, File::options().read(true))
}

fn busy(result: io::Result<File>) -> io::Result<()> {
    require(
        result.err().and_then(|e| e.raw_os_error()) == Some(libc::EBUSY),
        "expected conflicting claim",
    )
}

fn capture(
    rows: &[Partition],
    recheck: impl FnOnce() -> io::Result<Vec<Partition>>,
    mut emit: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    let p = select(rows)?;
    let source = claim(p)?;
    exporter::chunks(&source, p.sectors * 512, &mut emit)?;
    require(recheck()? == rows, "changed inventory")?;
    emit(b"complete")
}
