// SPDX-License-Identifier: MIT
//! One child of the isolated system probe. Never accept a subject or action from argv.
use std::{collections::HashMap, process::ExitCode, time::Duration};
use zbus::{
    blocking::{Connection, connection::Builder},
    zvariant::{OwnedObjectPath, Value},
};

const DRIVER: &str = "org.freedesktop.DBus";
const NM: &str = "org.freedesktop.NetworkManager";
const PK: &str = "org.freedesktop.PolicyKit1";
const LOGIN: &str = "org.freedesktop.login1";
const ACTIONS: [&str; 3] = [
    "org.freedesktop.NetworkManager.network-control",
    "org.freedesktop.NetworkManager.settings.modify.own",
    "org.freedesktop.NetworkManager.settings.modify.system",
];
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn owner(bus: &Connection, name: &str) -> Result<String> {
    Ok(bus
        .call_method(
            Some(DRIVER),
            "/org/freedesktop/DBus",
            Some(DRIVER),
            "GetNameOwner",
            &(name,),
        )?
        .body()
        .deserialize()?)
}

fn identify(bus: &Connection, name: &str, login: &str) -> Result<()> {
    for (method, expected) in [
        ("GetConnectionUnixProcessID", std::process::id()),
        ("GetConnectionUnixUser", 1000),
    ] {
        let actual: u32 = bus
            .call_method(
                Some(DRIVER),
                "/org/freedesktop/DBus",
                Some(DRIVER),
                method,
                &(name,),
            )?
            .body()
            .deserialize()?;
        if actual != expected {
            return Err("caller identity changed".into());
        }
    }
    // The service child has no login session. A manager PAM session for the
    // same UID does not make this process an interactive seat occupant.
    match bus.call_method(
        Some(login),
        "/org/freedesktop/login1",
        Some("org.freedesktop.login1.Manager"),
        "GetSessionByPID",
        &(std::process::id(),),
    ) {
        Err(zbus::Error::MethodError(error, _, reply))
            if error.as_str() == "org.freedesktop.login1.NoSessionForPID"
                && reply.header().sender().is_some_and(|s| s.as_str() == login) => {}
        _ => return Err("logind did not confirm no session".into()),
    }
    let sessions: Vec<(String, u32, String, String, OwnedObjectPath)> = bus
        .call_method(
            Some(login),
            "/org/freedesktop/login1",
            Some("org.freedesktop.login1.Manager"),
            "ListSessions",
            &(),
        )?
        .body()
        .deserialize()?;
    let mut user = sessions.iter().filter(|s| s.1 == 1000);
    if !user.next().is_some_and(|s| s.3.is_empty()) || user.next().is_some() {
        return Err("unexpected user seats".into());
    }
    Ok(())
}

fn decision(nm: &str, authorized: bool, challenge: bool) -> Result<&'static str> {
    match (nm, authorized, challenge) {
        ("auth", false, true) => Ok("auth"),
        ("yes", true, false) => Ok("yes"),
        ("no", false, false) => Ok("no"),
        _ => Err("inconsistent authorization".into()),
    }
}

fn run() -> Result<()> {
    // SAFETY: Linux credential getters, with no output buffer for zero groups.
    if unsafe {
        (
            libc::getuid(),
            libc::geteuid(),
            libc::getgid(),
            libc::getegid(),
            libc::getgroups(0, std::ptr::null_mut()),
        )
    } != (1000, 1000, 1000, 1000, 0)
    {
        return Err("unexpected credentials".into());
    }
    let bus = Builder::address("unix:path=/run/dbus/system_bus_socket")?
        .method_timeout(Duration::from_secs(4))
        .build()?;
    let name = bus.unique_name().ok_or("missing unique name")?.as_str();
    let login = owner(&bus, LOGIN)?;
    let nm = owner(&bus, NM)?;
    let pk = owner(&bus, PK)?;
    identify(&bus, name, &login)?;
    let reply = bus.call_method(
        Some(nm.as_str()),
        "/org/freedesktop/NetworkManager",
        Some(NM),
        "GetPermissions",
        &(),
    )?;
    if reply.header().sender().is_none_or(|s| s.as_str() != nm) {
        return Err("NM sender".into());
    }
    let permissions: HashMap<String, String> = reply.body().deserialize()?;
    let subject = (
        "system-bus-name",
        HashMap::from([("name", Value::from(name))]),
    );
    let mut results = Vec::new();
    for action in ACTIONS {
        let reply = bus.call_method(
            Some(pk.as_str()),
            "/org/freedesktop/PolicyKit1/Authority",
            Some("org.freedesktop.PolicyKit1.Authority"),
            "CheckAuthorization",
            &(&subject, action, HashMap::<&str, &str>::new(), 0u32, ""),
        )?;
        if reply.header().sender().is_none_or(|s| s.as_str() != pk) {
            return Err("authority sender".into());
        }
        let ((authorized, challenge, _),): ((bool, bool, HashMap<String, String>),) =
            reply.body().deserialize()?;
        results.push(decision(
            permissions.get(action).ok_or("missing permission")?,
            authorized,
            challenge,
        )?);
    }
    identify(&bus, name, &login)?;
    if owner(&bus, LOGIN)? != login || owner(&bus, NM)? != nm || owner(&bus, PK)? != pk {
        return Err("owner changed".into());
    }
    println!(
        "{} {name} {nm} {pk} 1000 no-session no-seat {}",
        std::process::id(),
        results.join(" ")
    );
    Ok(())
}

fn main() -> ExitCode {
    if cfg!(target_arch = "aarch64") && std::env::args_os().len() == 1 && run().is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[test]
fn wire_shapes() {
    let subject = (
        "system-bus-name",
        HashMap::from([("name", Value::from(":1.42"))]),
    );
    let check = zbus::Message::method_call("/", "CheckAuthorization")
        .unwrap()
        .build(&(&subject, ACTIONS[0], HashMap::<&str, &str>::new(), 0u32, ""))
        .unwrap();
    assert_eq!(check.body().signature().to_string(), "((sa{sv})sa{ss}us)");
    let reply = zbus::Message::method_return(&check.header())
        .unwrap()
        .build(&((false, true, HashMap::<String, String>::new()),))
        .unwrap();
    let ((authorized, challenge, _),): ((bool, bool, HashMap<String, String>),) =
        reply.body().deserialize().unwrap();
    assert!(!authorized && challenge);
}

#[test]
fn decisions_require_agreement() {
    for label in ["yes", "no", "auth", "unknown"] {
        for a in [false, true] {
            for c in [false, true] {
                assert_eq!(
                    decision(label, a, c).ok(),
                    match (a, c) {
                        (true, false) => Some("yes"),
                        (false, false) => Some("no"),
                        (false, true) => Some("auth"),
                        _ => None,
                    }
                    .filter(|s| *s == label)
                );
            }
        }
    }
}
