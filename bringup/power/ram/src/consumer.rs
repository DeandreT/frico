// SPDX-License-Identifier: MIT
use crate::Report;
use std::io;

/// Build one worker's nonblocking report callback. Both hooks must return
/// promptly, independently of the sender. `Ok` means the response has taken
/// ownership for the rest of this worker's lifetime. `Err` leaves the next
/// qualifying report eligible to retry. No retries are scheduled here.
///
/// `observe` sees every report after dispatch, with `Some(result)` only
/// when an action was attempted. Use a no-op or best-effort telemetry here.
pub fn consume_reports(
    mut respond: impl FnMut(&Report) -> io::Result<()>,
    mut observe: impl FnMut(Report, Option<io::Result<()>>),
) -> impl FnMut(Report) {
    let mut active = false;
    move |report| {
        let attempt = (report.request_power_off && !active).then(|| {
            let result = respond(&report);
            active = result.is_ok();
            result
        });
        observe(report, attempt);
    }
}
