// SPDX-License-Identifier: MIT
use crate::plan::{Hash, hash};
use crate::require;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::io::{self, Read, Write};

type Auth = Hmac<Sha256>;

pub fn session(
    wire: &mut (impl Read + Write),
    key: &Hash,
    plan: &[u8],
    install: impl FnOnce(&mut dyn Read) -> io::Result<()>,
) -> io::Result<()> {
    let (_, receipt) = authenticate(wire, key, plan)?;
    install(wire)?;
    finish(wire, &receipt)
}

pub(crate) fn authenticate(
    wire: &mut (impl Read + Write),
    key: &Hash,
    plan: &[u8],
) -> io::Result<(Hash, Hash)> {
    let mut request = [0u8; 33];
    wire.read_exact(&mut request)?;
    require(request[0] == b'!', "installer greeting")?;
    let mut nonce = [0; 32];
    getrandom::getrandom(&mut nonce).map_err(|_| io::Error::other("entropy"))?;
    let id = hash(plan);
    let mac = |label: &[u8]| {
        let mut m = Auth::new_from_slice(key).unwrap();
        m.update(label);
        m.update(&id);
        m.update(&request[1..]);
        m.update(&nonce);
        m
    };
    wire.write_all(b"FRICO_INSTALL_V1\n")?;
    wire.write_all(&id)?;
    wire.write_all(&nonce)?;
    wire.write_all(&mac(b"hello").finalize().into_bytes())?;
    let mut response = [0; 32];
    wire.read_exact(&mut response)?;
    mac(b"write")
        .verify_slice(&response)
        .map_err(|_| io::Error::other("host authentication"))?;
    Ok((nonce, mac(b"verified").finalize().into_bytes().into()))
}

pub(crate) fn finish(wire: &mut (impl Read + Write), receipt: &Hash) -> io::Result<()> {
    wire.write_all(receipt)?;
    // Keep the gadget up until the host has received the complete receipt.
    let mut ack = [0];
    wire.read_exact(&mut ack)?;
    require(ack == *b".", "receipt acknowledgment")
}
