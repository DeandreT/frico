// SPDX-License-Identifier: MIT

use std::{io, path::Path};

use crate::{Check, bounded_read, mounts::Options};

pub(crate) fn inspect(lower: &Path, options: Options<'_>, index: &[u8]) -> Check<()> {
    match bounded_read("/system-observation", 2048) {
        Ok(bytes) => report(lower, options, index, &bytes),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err("system_observation"),
    }
}

#[cfg(feature = "system-observation")]
fn report(lower: &Path, options: Options<'_>, index: &[u8], payload: &[u8]) -> Check<()> {
    use artifact_integrity::{
        digest::Sha256Digest,
        system_observation::{POLICY, Profile, inspect},
    };

    let (context, text) = std::str::from_utf8(payload)
        .ok()
        .and_then(|text| text.split_once('\n'))
        .ok_or("system_observation")?;
    let mut fields = context.split(' ');
    let [
        Some(policy),
        Some(nonce),
        Some(subvol),
        Some(volume),
        Some(target),
        Some(index_pin),
        Some(profile_pin),
        None,
    ] = std::array::from_fn(|_| fields.next())
    else {
        return Err("system_observation");
    };
    if policy != POLICY
        || nonce != options.nonce
        || subvol != options.subvolid.to_string()
        || ![volume, target, index_pin, profile_pin]
            .into_iter()
            .all(|pin| crate::is_hex(pin, 64))
        || Sha256Digest::of(index).to_hex() != index_pin
        || Sha256Digest::of(text.as_bytes()).to_hex() != profile_pin
    {
        return Err("system_observation");
    }
    let profile = Profile::parse(text).ok_or("system_observation")?;
    crate::mounts::Mounts::verify_mounts(options.subvolid, false)?;
    let statuses = inspect(lower, &profile)
        .map_err(|_| "system_observation")?
        .receipt_fields()
        .join(" ");
    let digest = Sha256Digest::of(format!("{context}\n{statuses}\n").as_bytes());
    println!("FRICO_SYSTEM_OBSERVATION {nonce} {statuses} {digest}");
    Ok(())
}

#[cfg(not(feature = "system-observation"))]
fn report(_: &Path, _: Options<'_>, _: &[u8], _: &[u8]) -> Check<()> {
    Err("system_observation")
}
