// SPDX-License-Identifier: MIT
//! Fixed Xwayland client for the isolated headless graphics witness.

mod x11;

use std::{
    env,
    io::{self, Write},
    process::ExitCode,
    thread,
    time::{Duration, Instant},
};

use guest_user_gamescope::{HEIGHT as DISPLAY_HEIGHT, PATCH, WIDTH as DISPLAY_WIDTH};
use x11::{Connection, invalid, le32};

const KEYCODE: u8 = 74; // XKB evdev F8 in the fixed guest.
const BACKGROUND: u32 = 0xff0000;
const BEFORE: u32 = 0x0000ff;
const AFTER: u32 = 0x00ff00;
const FRAME: [u16; 4] = [0, 0, DISPLAY_WIDTH, DISPLAY_HEIGHT];

const KEY_PRESS: u8 = 2;
const KEY_RELEASE: u8 = 3;
const EXPOSE: u8 = 12;
const EVENT_LIMIT: usize = 4096;

fn announce(message: std::fmt::Arguments<'_>) -> io::Result<()> {
    let mut out = io::stdout().lock();
    out.write_fmt(message)?;
    out.flush()
}

fn paint(display: u8, conn: &mut Connection) -> io::Result<()> {
    let window = conn.setup.base | 1;
    let gc = conn.setup.base | 2;
    let root = conn.setup.root;
    let mut create = [0; 36];
    create[..4].copy_from_slice(&window.to_le_bytes());
    create[4..8].copy_from_slice(&root.to_le_bytes());
    create[12..14].copy_from_slice(&DISPLAY_WIDTH.to_le_bytes());
    create[14..16].copy_from_slice(&DISPLAY_HEIGHT.to_le_bytes());
    create[18..20].copy_from_slice(&1u16.to_le_bytes()); // InputOutput
    create[24..28].copy_from_slice(&((1u32 << 1) | (1 << 11)).to_le_bytes());
    create[28..32].copy_from_slice(&BACKGROUND.to_le_bytes());
    let event_mask: u32 = (1 << 15) | (1 << 1) | 1; // Exposure, KeyRelease, KeyPress
    create[32..36].copy_from_slice(&event_mask.to_le_bytes());
    conn.write(1, 0, &create)?;

    let mut graphics = [0; 12];
    graphics[..4].copy_from_slice(&gc.to_le_bytes());
    graphics[4..8].copy_from_slice(&window.to_le_bytes());
    conn.write(55, 0, &graphics)?;
    conn.write(8, 0, &window.to_le_bytes())?;

    let mut ready = false;
    let mut pressed = false;
    let mut changed = false;
    for _ in 0..EVENT_LIMIT {
        let event = conn.event()?;
        match event[0] {
            EXPOSE if le32(&event[4..8]) == window => {
                conn.fill(window, gc, BACKGROUND, FRAME)?;
                conn.fill(window, gc, if changed { AFTER } else { BEFORE }, PATCH)?;
                if !ready {
                    let deadline = Instant::now() + Duration::from_secs(15);
                    while conn.focus()? != window {
                        if Instant::now() >= deadline {
                            return Err(invalid("client never focused"));
                        }
                        thread::sleep(Duration::from_millis(40));
                    }
                    announce(format_args!(
                        "FRICO_GRAPHICS_CLIENT_READY :{display} {window}\n"
                    ))?;
                    ready = true;
                }
            }
            KEY_PRESS | KEY_RELEASE if event[1] == KEYCODE && le32(&event[12..16]) == window => {
                if !ready
                    || changed
                    || conn.focus()? != window
                    || pressed == (event[0] == KEY_PRESS)
                {
                    return Err(invalid("unexpected key event"));
                }
                pressed = event[0] == KEY_PRESS;
                if !pressed {
                    conn.fill(window, gc, AFTER, PATCH)?;
                    if conn.focus()? != window {
                        return Err(invalid("repaint lost focus"));
                    }
                    changed = true;
                    announce(format_args!("FRICO_GRAPHICS_CLIENT_REPAINTED\n"))?;
                }
            }
            _ => {}
        }
    }
    Err(invalid("client event limit"))
}

fn send_key(conn: &mut Connection, window: u32) -> io::Result<()> {
    let reply = conn.reply(98, 0, &[5, 0, 0, 0, b'X', b'T', b'E', b'S', b'T', 0, 0, 0])?;
    if reply[8] != 1 || reply[9] < 128 || conn.focus()? != window {
        return Err(invalid("focused XTEST unavailable"));
    }
    let opcode = reply[9];
    for kind in [KEY_PRESS, KEY_RELEASE] {
        let mut input = [0; 32];
        input[0] = kind;
        input[1] = KEYCODE;
        conn.write(opcode, 2, &input)?;
    }
    if conn.focus()? != window {
        return Err(invalid("input lost focus"));
    }
    Ok(())
}

fn run() -> io::Result<()> {
    let display = x11::display_number(&env::var("DISPLAY").map_err(io::Error::other)?)?;
    let mut conn = Connection::open(display)?;
    let mut args = env::args();
    args.next();
    match (args.next().as_deref(), args.next(), args.next()) {
        (None, None, None) => paint(display, &mut conn),
        (Some("key"), Some(window), None) => {
            let window = window.parse().map_err(io::Error::other)?;
            if window <= 1 {
                return Err(invalid("invalid window"));
            }
            send_key(&mut conn, window)
        }
        _ => Err(invalid("invalid client role")),
    }
}

fn main() -> ExitCode {
    if let Err(error) = run() {
        eprintln!("graphics client: {error}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
