// SPDX-License-Identifier: MIT

use crate::report::EyeReport;

pub(crate) struct Pattern {
    pub background: [f32; 4],
    pub center: [f32; 4],
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl Pattern {
    pub(crate) fn new(eye: usize, width: u32, height: u32) -> Self {
        // Saturated channels are invariant between UNORM and SRGB encoding.
        let (background, center) = if eye == 0 {
            ([1., 0., 0., 1.], [0., 0., 1., 1.])
        } else {
            ([0., 1., 0., 1.], [1., 1., 0., 1.])
        };
        Self {
            background,
            center,
            x: width / 4,
            y: height / 4,
            width: (width / 2).max(1),
            height: (height / 2).max(1),
        }
    }

    fn channels(color: [f32; 4], bgra: bool) -> [u8; 4] {
        let mut bytes = color.map(|channel| if channel == 1.0 { 255 } else { 0 });
        if bgra {
            bytes.swap(0, 2);
        }
        bytes
    }

    pub(crate) fn verify(
        &self,
        data: &[u8],
        width: u32,
        height: u32,
        bgra: bool,
        report: &mut EyeReport,
    ) -> bool {
        if width == 0
            || height == 0
            || data.len() as u64 != u64::from(width) * u64::from(height) * 4
        {
            return false;
        }
        let bg = Self::channels(self.background, bgra);
        let center = Self::channels(self.center, bgra);
        let mut hash = 14_695_981_039_346_656_037_u64;
        let mut outside = 0;
        let mut inside = 0;
        let mut mismatches = 0;
        let stride = width as usize * 4;
        for (y, row) in data.chunks_exact(stride).enumerate() {
            let center_row = (self.y..self.y + self.height).contains(&(y as u32));
            for (x, pixel) in row.chunks_exact(4).enumerate() {
                for channel in pixel {
                    hash = (hash ^ u64::from(*channel)).wrapping_mul(1_099_511_628_211);
                }
                let center_pixel =
                    center_row && (self.x..self.x + self.width).contains(&(x as u32));
                if center_pixel && pixel == center {
                    inside += 1;
                } else if !center_pixel && pixel == bg {
                    outside += 1;
                } else {
                    mismatches += 1;
                }
            }
        }
        report.width = width;
        report.height = height;
        report.bg_pixels_verified = outside;
        report.center_pixels_verified = inside;
        report.verified_pixel_count = outside + inside;
        report.mismatched_pixels = mismatches;
        report.pixel_fnv1a = hash;
        report.readback_verified = mismatches == 0
            && inside > 0
            && outside > 0
            && inside + outside == u64::from(width) * u64::from(height);
        report.readback_verified
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expected(eye: usize, bgra: bool) -> [u8; 64] {
        let (mut outside, mut inside) = if eye == 0 {
            ([255, 0, 0, 255], [0, 0, 255, 255])
        } else {
            ([0, 255, 0, 255], [255, 255, 0, 255])
        };
        if bgra {
            outside.swap(0, 2);
            inside.swap(0, 2);
        }
        let mut image = [0; 64];
        for (i, pixel) in image.chunks_exact_mut(4).enumerate() {
            pixel.copy_from_slice(if [5, 6, 9, 10].contains(&i) {
                &inside
            } else {
                &outside
            });
        }
        image
    }

    #[test]
    fn verifies_every_pixel_and_distinct_hashes_in_each_byte_order() {
        for bgra in [false, true] {
            let hashes = [0, 1].map(|eye| {
                let mut report = EyeReport::default();
                assert!(Pattern::new(eye, 4, 4).verify(
                    &expected(eye, bgra),
                    4,
                    4,
                    bgra,
                    &mut report
                ));
                assert_eq!(
                    (
                        report.verified_pixel_count,
                        report.bg_pixels_verified,
                        report.center_pixels_verified
                    ),
                    (16, 12, 4)
                );
                report.pixel_fnv1a
            });
            assert_ne!(hashes[0], hashes[1]);
        }
    }

    #[test]
    fn rejects_single_pixel_mutations_at_every_position_in_both_eyes() {
        for eye in 0..2 {
            for pixel in 0..16 {
                let mut image = expected(eye, false);
                image[pixel * 4 + 3] ^= 1;
                let mut report = EyeReport::default();
                assert!(!Pattern::new(eye, 4, 4).verify(&image, 4, 4, false, &mut report));
                assert_eq!(report.mismatched_pixels, 1);
                assert_eq!(report.verified_pixel_count, 15);
            }
        }
    }

    #[test]
    fn refuses_an_incomplete_transfer_and_a_swapped_eye() {
        let image = expected(1, false);
        let mut report = EyeReport::default();
        assert!(!Pattern::new(0, 4, 4).verify(&image[..60], 4, 4, false, &mut report));
        assert!(!Pattern::new(0, 4, 4).verify(&image, 4, 4, false, &mut report));
        assert_eq!(report.mismatched_pixels, 16);
    }
}
