// SPDX-License-Identifier: MIT
//! Fixed geometry and color verdict for the headless user-session fixture.

pub const WIDTH: u16 = 320;
pub const HEIGHT: u16 = 240;
pub const PATCH: [u16; 4] = [112, 88, 96, 64];
pub const RGBA_BYTES: usize = WIDTH as usize * HEIGHT as usize * 4;

#[derive(Debug, PartialEq, Eq)]
pub struct Repaint {
    pub background_pixels: u32,
    pub repainted_pixels: u32,
}

/// Check two decoded, native-size compositor frames. The two-pixel guard
/// around the rectangle allows filtering at its edge, not outside it.
pub fn verify_repaint(before: &[u8], after: &[u8]) -> Result<Repaint, &'static str> {
    if before.len() != RGBA_BYTES || after.len() != RGBA_BYTES {
        return Err("graphics_frame_size");
    }
    let mut result = Repaint {
        background_pixels: 0,
        repainted_pixels: 0,
    };
    let [left, top, width, height] = PATCH;
    for (index, (first, second)) in before
        .chunks_exact(4)
        .zip(after.chunks_exact(4))
        .enumerate()
    {
        let x = (index % WIDTH as usize) as u16;
        let y = (index / WIDTH as usize) as u16;
        if first[3] != 255 || second[3] != 255 {
            return Err("graphics_frame_alpha");
        }
        if !(left - 2..left + width + 2).contains(&x) || !(top - 2..top + height + 2).contains(&y) {
            if first != second || !primary(first, 0) {
                return Err("graphics_background");
            }
            result.background_pixels += 1;
        } else if (left + 2..left + width - 2).contains(&x)
            && (top + 2..top + height - 2).contains(&y)
        {
            if !primary(first, 2) || !primary(second, 1) {
                return Err("graphics_repaint");
            }
            result.repainted_pixels += 1;
        }
    }
    Ok(result)
}

fn primary(pixel: &[u8], channel: usize) -> bool {
    pixel[..3].iter().enumerate().all(|(i, value)| {
        if i == channel {
            *value >= 210
        } else {
            *value <= 55
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(center: [u8; 4]) -> Vec<u8> {
        let mut output = Vec::with_capacity(RGBA_BYTES);
        let [left, top, width, height] = PATCH;
        for y in 0..HEIGHT {
            for x in 0..WIDTH {
                let inside = (left..left + width).contains(&x) && (top..top + height).contains(&y);
                output.extend(if inside { center } else { [255, 0, 0, 255] });
            }
        }
        output
    }

    #[test]
    fn input_changes_only_the_expected_region() {
        let before = frame([0, 0, 255, 255]);
        let after = frame([0, 255, 0, 255]);
        assert_eq!(
            verify_repaint(&before, &after),
            Ok(Repaint {
                background_pixels: 70_000,
                repainted_pixels: 5520
            })
        );
        assert_eq!(verify_repaint(&before, &before), Err("graphics_repaint"));
        assert_eq!(verify_repaint(&after, &before), Err("graphics_repaint"));
        assert_eq!(verify_repaint(&before, &[]), Err("graphics_frame_size"));

        let mut changed = after;
        changed[1] = 5;
        assert_eq!(
            verify_repaint(&before, &changed),
            Err("graphics_background")
        );
        changed[3] = 254;
        assert_eq!(
            verify_repaint(&before, &changed),
            Err("graphics_frame_alpha")
        );
    }
}
