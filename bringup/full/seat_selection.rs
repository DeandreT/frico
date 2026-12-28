// SPDX-License-Identifier: MIT
//! Native selection loop. The Frame fixture supplies the Xlib and evdev ABI.
#![no_std]

#[derive(Default)]
struct Selection {
    right: bool,
    held: bool,
    pending: bool,
}

impl Selection {
    // Only commit a change on SYN_REPORT. Reject SYN_DROPPED, extra axes,
    // keys, repeats and a second excursion, even after returning to center.
    fn event(&mut self, kind: u16, code: u16, value: i32) -> bool {
        match (kind, code, value) {
            (3, 0, 127) if !self.pending && !self.right => self.pending = true,
            (3, 0, 0) if !self.pending && self.held => self.pending = true,
            (0, 0, 0) if self.pending => {
                self.pending = false;
                self.held = !self.held;
                self.right = true;
            }
            _ => return false,
        }
        true
    }
}

#[cfg(not(test))]
unsafe extern "C" {
    fn sample(kind: &mut u16, code: &mut u16, value: &mut i32) -> bool;
    fn checkpoint(right: bool, held: bool, redraw: bool) -> bool;
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "C" fn selection() -> bool {
    let mut state = Selection::default();
    // SAFETY: the C entry point owns the verified descriptor and window
    // throughout this call. sample writes one event to three local scalars.
    unsafe {
        if !checkpoint(false, false, true) {
            return false;
        }
        for _ in 0..2 {
            for _ in 0..2 {
                let (mut kind, mut code, mut value) = (0, 0, 0);
                if !sample(&mut kind, &mut code, &mut value) || !state.event(kind, code, value) {
                    return false;
                }
            }
            if state.pending || !checkpoint(state.right, state.held, state.held) {
                return false;
            }
        }
    }
    state.right && !state.held
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_change_only() {
        let mut s = Selection::default();
        assert!(s.event(3, 0, 127));
        assert!(!s.right);
        assert!(s.event(0, 0, 0));
        assert!(s.right && s.held);
        assert!(!s.event(3, 0, 127));
        assert!(s.event(3, 0, 0));
        assert!(s.event(0, 0, 0));
        assert!(s.right && !s.held);
        assert!(!s.event(3, 0, 127));
    }

    #[test]
    fn reject_other_frames() {
        for (kind, code, value) in [(0, 0, 0), (0, 3, 0), (1, 304, 1), (3, 1, 127), (3, 0, 0)] {
            assert!(!Selection::default().event(kind, code, value));
        }
    }
}
