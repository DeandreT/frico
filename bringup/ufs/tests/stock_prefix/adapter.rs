// SPDX-License-Identifier: MIT
use super::*;

#[test]
#[ignore = "dedicated stock recovery host and RAM request on generated files"]
fn stock_ram_return() -> io::Result<()> {
    for case in [
        "used-two",
        "original",
        "expired",
        "tail",
        "hole",
        "boot",
        "drift",
        "interrupt",
        "reply",
    ] {
        eprintln!("stock RAM adapter: {case}");
        exercise_adapter(case)?;
    }
    Ok(())
}

fn exercise_adapter(case: &str) -> io::Result<()> {
    let tmp = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let dir = tmp.path();
    fs::write(dir.join("generated-only"), [])?;
    let (mut local, remote) = UnixStream::pair()?;
    let mut child = Command::new("python3")
        .current_dir(dir)
        .arg("-B")
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../install/tests/stock_adapter_peer.py"))
        .arg(case)
        .stdin(Stdio::from(OwnedFd::from(remote)))
        .stdout(Stdio::piped())
        .spawn()?;
    let out = child.stdout.as_mut().unwrap();
    let mut signal = [0; 5];
    out.read_exact(&mut signal)?;
    assert_eq!(&signal, b"SEAL!");
    let seal = trial::Checkpoints::retain(dir, case)?;
    local.write_all(b"+")?;
    out.read_exact(&mut signal)?;
    assert_eq!(&signal, b"SCAN!");
    let current = dir.join("current");
    let mut expected = fs::read(&current)?;
    let original = fs::read(dir.join("preserved/userdata.img"))?;
    let request = fs::read(dir.join("measure.plan"))?;
    let geometry = fs::read(dir.join("images/geometry.txt"))?;
    let port = File::from(OwnedFd::from(local));
    Request::new(
        geometry.clone(),
        &request,
        &fs::read(dir.join("overlay/usr/lib/frico/ufs-recipient.der"))?,
        &inventory_at(dir),
    )?
    .run(
        &port,
        inventory_at(dir),
        || Ok(inventory_at(dir)),
        |_| panic!("measurement timeout"),
    )
    .map_err(|(_, e)| e)?;
    drop(port);
    out.read_exact(&mut signal)?;
    if matches!(case, "expired" | "tail" | "hole") {
        assert_eq!(&signal, b"STOP!");
        assert!(!dir.join("kit").exists());
    } else {
        assert_eq!(&signal, b"READY");
        let socket = UnixStream::connect(dir.join("prepared.sock"))?;
        socket.set_read_timeout(Some(Duration::from_secs(30)))?;
        let peer = File::from(OwnedFd::from(socket));
        let plan = fs::read(dir.join("unpacked.plan"))?;
        let key = fs::read(dir.join("kit/stock.key"))?;
        let live = || {
            let mut inventory = inventory_at(dir);
            if case == "boot" {
                inventory.rows[0].node = dir.join("bad-padding").to_str().unwrap().into();
            }
            Ok::<_, io::Error>(inventory)
        };
        if case == "drift" {
            expected[BLOCK as usize] ^= 1;
            fs::write(&current, &expected)?;
        }
        let receiver = recovery::Request::new(geometry, &plan, &key, &live()?)?;
        let result = receiver.run(&peer, live()?, live, |_| panic!("recovery timeout"));
        drop(peer);
        match case {
            "used-two" | "original" => result.map_err(|(_, e)| e)?,
            "boot" => assert_eq!(result.unwrap_err().1.to_string(), "stock reference"),
            "drift" => assert_eq!(
                result.unwrap_err().1.to_string(),
                "used measurement changed"
            ),
            "interrupt" | "reply" => assert!(result.is_err()),
            _ => unreachable!(),
        }
        assert!(dir.join("kit/attempted").exists());
    }
    assert!(child.wait()?.success(), "{case}");
    let written = match case {
        "used-two" | "reply" => PREFIX as usize,
        "interrupt" => BLOCK as usize,
        _ => 0,
    };
    assert_eq!(current.with_extension("claimed").exists(), written != 0);
    expected[..written].copy_from_slice(&original[..written]);
    assert!(fs::read(current)? == expected);
    if matches!(case, "used-two" | "original" | "reply") {
        assert!(expected == original);
    }
    seal.verify(dir, &request, &original)
}
