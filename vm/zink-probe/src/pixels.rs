// SPDX-License-Identifier: MIT

use crate::report::{Pixels, Samples};

pub(crate) const WIDTH: usize = 64;
pub(crate) const HEIGHT: usize = 64;
pub(crate) const PIXEL_BYTES: usize = WIDTH * HEIGHT * 4;
pub(crate) const CLEAR: [u8; 4] = [20, 40, 180, 255];
pub(crate) const LEFT: [u8; 4] = [224, 64, 32, 255];
pub(crate) const LOWER_RIGHT: [u8; 4] = [32, 208, 96, 255];

pub(crate) fn inspect(bytes: &[u8; PIXEL_BYTES]) -> Pixels {
    let mut result = Pixels {
        pixels_total: WIDTH * HEIGHT,
        ..Pixels::default()
    };
    let mut digest = 14_695_981_039_346_656_037_u64;
    for (index, rgba) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let (x, y) = (index % WIDTH, index / WIDTH);
        let (expected, region) = if x < WIDTH / 2 {
            (LEFT, &mut result.region_left_ok)
        } else if y < HEIGHT / 2 {
            (LOWER_RIGHT, &mut result.region_bottom_right_ok)
        } else {
            (CLEAR, &mut result.region_top_right_ok)
        };
        let mut delta = 0;
        for (&channel, wanted) in rgba.iter().zip(expected) {
            delta = delta.max(channel.abs_diff(wanted));
            digest = (digest ^ u64::from(channel)).wrapping_mul(1_099_511_628_211);
        }
        result.max_channel_delta = result.max_channel_delta.max(delta);
        if delta == 0 {
            *region += 1;
            result.pixels_matched += 1;
        }
    }
    result.pixels_bad = result.pixels_total - result.pixels_matched;
    result.render_ok = result.pixels_bad == 0;
    result.fnv1a_64 = format!("{digest:016x}");
    let sample = |x, y| {
        let at = (y * WIDTH + x) * 4;
        [bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]
    };
    result.samples = Samples {
        left_8_16: sample(8, 16),
        seam_left_31_16: sample(31, 16),
        seam_right_32_16: sample(32, 16),
        bottom_right_48_16: sample(48, 16),
        top_right_48_48: sample(48, 48),
    };
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> [u8; PIXEL_BYTES] {
        let mut bytes = [0; PIXEL_BYTES];
        for (y, row) in bytes
            .as_chunks_mut::<{ WIDTH * 4 }>()
            .0
            .iter_mut()
            .enumerate()
        {
            for (x, rgba) in row.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                rgba.copy_from_slice(if x < 32 {
                    &LEFT
                } else if y < 32 {
                    &LOWER_RIGHT
                } else {
                    &CLEAR
                });
            }
        }
        bytes
    }

    #[test]
    fn complete_reference_matches_pinned_regions_samples_and_digest() {
        let result = inspect(&fixture());
        assert!(result.render_ok);
        assert_eq!(result.pixels_matched, 4096);
        assert_eq!(result.region_left_ok, 2048);
        assert_eq!(result.region_bottom_right_ok, 1024);
        assert_eq!(result.region_top_right_ok, 1024);
        assert_eq!(result.samples.seam_left_31_16, LEFT);
        assert_eq!(result.samples.seam_right_32_16, LOWER_RIGHT);
        assert_eq!(result.fnv1a_64, "e6a7a84477e68325");
    }

    #[test]
    fn alpha_and_an_unsampled_pixel_are_verified() {
        let mut input = fixture();
        input[3] = 0;
        let result = inspect(&input);
        assert!(!result.render_ok);
        assert_eq!(result.pixels_bad, 1);
        assert_eq!(result.max_channel_delta, 255);
        assert_eq!(result.region_left_ok, 2047);
        assert_ne!(result.fnv1a_64, "e6a7a84477e68325");
    }
}
