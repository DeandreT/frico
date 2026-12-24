// SPDX-License-Identifier: MIT

use std::{io, path::Path};

use crate::{Check, bounded_read, mounts::Options};

pub fn inspect(merged: &Path, options: Options<'_>, index: &[u8]) -> Check<()> {
    match bounded_read("/session-binding", 1536) {
        Ok(bytes) => report(merged, options, index, &bytes),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err("session_binding"),
    }
}

#[cfg(feature = "loader-preflight-fixture")]
fn report(merged: &Path, options: Options<'_>, index: &[u8], bytes: &[u8]) -> Check<()> {
    use artifact_integrity::{
        digest::Sha256Digest,
        loader_preflight::{SESSION_POLICY, SessionPins, inspect_session_binding},
    };

    let (context, contents) = std::str::from_utf8(bytes)
        .ok()
        .and_then(|text| text.split_once('\n'))
        .ok_or("session_binding")?;
    let [policy, nonce, subvol, volume, target, target_index, pins] =
        <[&str; 7]>::try_from(context.split(' ').collect::<Vec<_>>())
            .map_err(|_| "session_binding")?;
    if policy != SESSION_POLICY
        || nonce != options.nonce
        || subvol != options.subvolid.to_string()
        || ![volume, target, target_index, pins]
            .into_iter()
            .all(|value| crate::is_hex(value, 64))
        || Sha256Digest::of(index).to_hex() != target_index
        || Sha256Digest::of(contents.as_bytes()).to_hex() != pins
    {
        return Err("session_binding");
    }
    let parsed = SessionPins::parse(contents).ok_or("session_binding")?;
    let status = inspect_session_binding(merged, &parsed)
        .err()
        .unwrap_or("pass");
    let digest = Sha256Digest::of(format!("{context}\n{status}\n").as_bytes());
    println!("FRICO_SESSION_BINDING {nonce} {status} {digest}");
    Ok(())
}

#[cfg(not(feature = "loader-preflight-fixture"))]
fn report(_: &Path, _: Options<'_>, _: &[u8], _: &[u8]) -> Check<()> {
    Err("session_binding")
}
