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
enum Request<'a> {
    Profile {
        context: &'a str,
        profile: artifact_integrity::system_observation::Profile<'a>,
    },
    Packaged {
        context: &'a str,
    },
}

#[cfg(feature = "system-observation")]
fn parse_request<'a>(options: Options<'_>, index: &[u8], payload: &'a [u8]) -> Check<Request<'a>> {
    use artifact_integrity::{
        digest::Sha256Digest,
        system_observation::{PACKAGED_POLICY, POLICY, Profile},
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
    if nonce != options.nonce
        || subvol != options.subvolid.to_string()
        || ![volume, target, index_pin, profile_pin]
            .into_iter()
            .all(|pin| crate::is_hex(pin, 64))
        || Sha256Digest::of(index).to_hex() != index_pin
        || Sha256Digest::of(text.as_bytes()).to_hex() != profile_pin
    {
        return Err("system_observation");
    }
    match policy {
        POLICY => {
            let profile = Profile::parse(text).ok_or("system_observation")?;
            Ok(Request::Profile { context, profile })
        }
        PACKAGED_POLICY => {
            if text != format!("{PACKAGED_POLICY}\n") {
                return Err("system_observation");
            }
            Ok(Request::Packaged { context })
        }
        _ => Err("system_observation"),
    }
}

#[cfg(feature = "system-observation")]
fn report(lower: &Path, options: Options<'_>, index: &[u8], payload: &[u8]) -> Check<()> {
    use artifact_integrity::{
        digest::Sha256Digest,
        system_observation::{PACKAGED_POLICY, inspect, inspect_packaged_session},
    };

    let request = parse_request(options, index, payload)?;
    crate::mounts::Mounts::verify_mounts(options.subvolid, false)?;
    let nonce = options.nonce;
    match request {
        Request::Profile { context, profile } => {
            let statuses = inspect(lower, &profile)
                .map_err(|_| "system_observation")?
                .receipt_fields()
                .join(" ");
            let digest = Sha256Digest::of(format!("{context}\n{statuses}\n").as_bytes());
            println!("FRICO_SYSTEM_OBSERVATION {nonce} {statuses} {digest}");
        }
        Request::Packaged { context } => {
            let statuses = inspect_packaged_session(lower)
                .map_err(|_| "system_observation")?
                .receipt_fields()
                .join(" ");
            let digest = Sha256Digest::of(format!("{context}\n{statuses}\n").as_bytes());
            println!("FRICO_SYSTEM_OBSERVATION {nonce} {PACKAGED_POLICY} {statuses} {digest}");
        }
    }
    Ok(())
}

#[cfg(not(feature = "system-observation"))]
fn report(_: &Path, _: Options<'_>, _: &[u8], _: &[u8]) -> Check<()> {
    Err("system_observation")
}

#[cfg(all(test, feature = "system-observation"))]
mod tests {
    use artifact_integrity::{
        digest::Sha256Digest,
        system_observation::{PACKAGED_POLICY, POLICY},
    };

    use super::*;

    fn options() -> Options<'static> {
        Options {
            nonce: "0123456789abcdef0123456789abcdef",
            subvolid: 5,
            metadata_fixture: false,
        }
    }

    fn payload(policy: &str, body: &str, index: &[u8]) -> Vec<u8> {
        let pin = "a".repeat(64);
        let index_pin = Sha256Digest::of(index).to_hex();
        let body_pin = Sha256Digest::of(body.as_bytes()).to_hex();
        format!(
            "{policy} {} 5 {pin} {pin} {index_pin} {body_pin}\n{body}",
            options().nonce
        )
        .into_bytes()
    }

    #[test]
    fn parses_distinct_policies_and_refuses_cross_policy_and_extra_lines() {
        let index = b"dir\t755\t-\tusr\n";
        let packaged_body = format!("{PACKAGED_POLICY}\n");
        assert!(matches!(
            parse_request(
                options(),
                index,
                &payload(PACKAGED_POLICY, &packaged_body, index)
            ),
            Ok(Request::Packaged { .. })
        ));
        let pin = "b".repeat(64);
        let profile_body = format!(
            "{POLICY}\nconfig {pin} /etc/sddm.conf\ndesktop {pin} /usr/share/wayland-sessions/a.desktop\nlauncher /usr/bin/steam\nclient -\n"
        );
        assert!(matches!(
            parse_request(options(), index, &payload(POLICY, &profile_body, index)),
            Ok(Request::Profile { .. })
        ));

        // Cross-policy and malformed bodies must fail closed.
        for bad in [
            payload(POLICY, &packaged_body, index),
            payload(PACKAGED_POLICY, &profile_body, index),
            payload(
                PACKAGED_POLICY,
                &format!("{PACKAGED_POLICY}\nextra\n"),
                index,
            ),
            payload(PACKAGED_POLICY, PACKAGED_POLICY, index),
            payload(PACKAGED_POLICY, &format!("{PACKAGED_POLICY} \n"), index),
            payload("unknown-policy-v1", &packaged_body, index),
        ] {
            assert!(parse_request(options(), index, &bad).is_err());
        }
    }
}
