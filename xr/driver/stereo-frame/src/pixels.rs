// SPDX-License-Identifier: MIT

use crate::report::EyeReport;

#[cfg(any(feature = "visible-capture", test))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PixelRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

#[cfg(any(feature = "visible-capture", test))]
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct ClearRegion {
    pub rect: PixelRect,
    pub color: [f32; 4],
}

pub(crate) struct Pattern {
    #[cfg(feature = "fex-visible")]
    pub challenge: Option<u32>,
    pub background: [f32; 4],
    pub center: [f32; 4],
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl Pattern {
    #[cfg(any(not(feature = "fex-visible"), test))]
    pub(crate) fn new(eye: usize, width: u32, height: u32) -> Self {
        // Saturated channels are invariant between UNORM and SRGB encoding.
        let (background, center) = if eye == 0 {
            ([1., 0., 0., 1.], [0., 0., 1., 1.])
        } else {
            ([0., 1., 0., 1.], [1., 1., 0., 1.])
        };
        Self {
            #[cfg(feature = "fex-visible")]
            challenge: None,
            background,
            center,
            x: width / 4,
            y: height / 4,
            width: (width / 2).max(1),
            height: (height / 2).max(1),
        }
    }

    #[cfg(any(feature = "visible-capture", test))]
    pub(crate) fn clear_regions(&self, width: u32, height: u32) -> ([ClearRegion; 5], usize) {
        let empty = ClearRegion {
            rect: PixelRect {
                x: 0,
                y: 0,
                width: 0,
                height: 0,
            },
            color: [0.0; 4],
        };
        let mut out = [empty; 5];
        if width == 0 || height == 0 || self.width == 0 || self.height == 0 {
            return (out, 0);
        }
        let (Some(right), Some(bottom)) = (
            self.x.checked_add(self.width),
            self.y.checked_add(self.height),
        ) else {
            return (out, 0);
        };
        if right > width || bottom > height {
            return (out, 0);
        }
        let mut len = 0;
        let mut push = |x: u32, y: u32, w: u32, h: u32, color: [f32; 4]| {
            if w > 0 && h > 0 {
                out[len] = ClearRegion {
                    rect: PixelRect {
                        x,
                        y,
                        width: w,
                        height: h,
                    },
                    color,
                };
                len += 1;
            }
        };
        // Partition the exterior into up to four non-overlapping background strips,
        // then emit the center rectangle so every pixel is written once in its final color.
        push(0, 0, width, self.y, self.background);
        push(0, bottom, width, height - bottom, self.background);
        push(0, self.y, self.x, self.height, self.background);
        push(right, self.y, width - right, self.height, self.background);
        push(self.x, self.y, self.width, self.height, self.center);
        (out, len)
    }

    // Exact inverse sRGB transfer of code 188. Limiting the linear peak
    // keeps filtered complementary channels from turning into white seams.
    #[cfg(feature = "fex-visible")]
    const PEAK: f32 = 0.502_886_5;

    #[cfg(feature = "fex-visible")]
    pub fn guarded(eye: usize, word: u32) -> Self {
        let [x, y, width, height] = [220, 496, 456, 511];
        let p = Self::PEAK;
        let (background, center) = if eye == 0 {
            ([p, 0., 0., 1.], [0., 0., p, 1.])
        } else {
            ([0., p, 0., 1.], [p, p, 0., 1.])
        };
        Self {
            challenge: Some(word),
            background,
            center,
            x,
            y,
            width,
            height,
        }
    }

    // One bit per cell, little endian, row major. The other color is
    // cyan for the left eye and magenta for the right eye.
    #[cfg(feature = "fex-visible")]
    pub(crate) fn cell(&self, index: u32) -> [f32; 4] {
        if self.challenge.unwrap_or(0) & (1 << index) == 0 {
            self.center
        } else if self.background[0] > 0.0 {
            [0., Self::PEAK, Self::PEAK, 1.]
        } else {
            [Self::PEAK, 0., Self::PEAK, 1.]
        }
    }

    pub(crate) fn channels(color: [f32; 4], bgra: bool) -> [u8; 4] {
        let mut bytes = color.map(|channel| {
            #[cfg(feature = "fex-visible")]
            if channel == Self::PEAK {
                return 188;
            }
            if channel == 1.0 { 255 } else { 0 }
        });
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
                #[cfg(feature = "fex-visible")]
                let center = if center_pixel && self.challenge.is_some() {
                    // Invert floor(i * extent / cells) without losing the odd row.
                    let col = ((x as u32).clamp(224, 671) - 224) / 56;
                    let row = (((y as u32).clamp(500, 1002) - 499) * 4 - 1) / 503;
                    Self::channels(self.cell(row * 8 + col), bgra)
                } else {
                    center
                };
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

    fn rasterize_regions(
        width: u32,
        height: u32,
        regions: &[ClearRegion],
        bgra: bool,
    ) -> (alloc::vec::Vec<u8>, alloc::vec::Vec<u8>) {
        let total = (width as usize) * (height as usize);
        let mut image = alloc::vec![0_u8; total * 4];
        let mut writes = alloc::vec![0_u8; total];
        for region in regions {
            let r = region.rect;
            assert!(r.width > 0 && r.height > 0);
            assert!(r.x + r.width <= width && r.y + r.height <= height);
            let bytes = Pattern::channels(region.color, bgra);
            for y in r.y..r.y + r.height {
                for x in r.x..r.x + r.width {
                    let idx = y as usize * width as usize + x as usize;
                    writes[idx] = writes[idx].saturating_add(1);
                    image[idx * 4..idx * 4 + 4].copy_from_slice(&bytes);
                }
            }
        }
        (image, writes)
    }

    #[test]
    fn clear_regions_partition_every_pixel_once_for_odd_even_and_real_extents() {
        let extents = [
            (1, 1),
            (1, 5),
            (5, 1),
            (2, 2),
            (3, 3),
            (4, 4),
            (5, 7),
            (7, 5),
            (15, 16),
            (16, 15),
            (17, 19),
            (64, 48),
            (896, 1007),
        ];
        for (width, height) in extents {
            for bgra in [false, true] {
                let mut hashes = [0_u64; 2];
                for eye in 0..2 {
                    let pattern = Pattern::new(eye, width, height);
                    let (regions, len) = pattern.clear_regions(width, height);
                    assert!(len >= 1 && len <= 5);
                    let (image, writes) = rasterize_regions(width, height, &regions[..len], bgra);
                    assert!(
                        writes.iter().all(|&count| count == 1),
                        "expected exact once coverage for {width}x{height} eye {eye}"
                    );
                    if width > 1 || height > 1 {
                        let mut report = EyeReport::default();
                        assert!(pattern.verify(&image, width, height, bgra, &mut report));
                        assert_eq!(report.mismatched_pixels, 0);
                        assert_eq!(
                            report.verified_pixel_count,
                            u64::from(width) * u64::from(height)
                        );
                        hashes[eye] = report.pixel_fnv1a;
                        if (width, height) == (896, 1007) {
                            assert_eq!(len, 5);
                            assert_eq!(report.bg_pixels_verified, 676_928);
                            assert_eq!(report.center_pixels_verified, 225_344);
                        }
                    } else {
                        assert_eq!(len, 1);
                        assert_eq!(&image[..4], &Pattern::channels(pattern.center, bgra)[..]);
                    }
                }
                if width > 1 || height > 1 {
                    assert_ne!(hashes[0], hashes[1]);
                }
            }
        }
    }

    #[test]
    fn clear_regions_rejects_zero_and_out_of_bounds_extents_and_catches_gaps() {
        for (w, h) in [(0, 0), (0, 16), (16, 0)] {
            assert_eq!(Pattern::new(0, w, h).clear_regions(w, h).1, 0);
        }
        let bad_bounds = Pattern {
            #[cfg(feature = "fex-visible")]
            challenge: None,
            background: [1., 0., 0., 1.],
            center: [0., 0., 1., 1.],
            x: 3,
            y: 1,
            width: 2,
            height: 2,
        };
        assert_eq!(bad_bounds.clear_regions(4, 4).1, 0);
        let overflow = Pattern {
            x: u32::MAX,
            width: 2,
            ..bad_bounds
        };
        assert_eq!(overflow.clear_regions(4, 4).1, 0);

        let pattern = Pattern::new(0, 15, 17);
        let (regions, len) = pattern.clear_regions(15, 17);
        assert_eq!(len, 5);
        for omitted in 0..len {
            let subset: alloc::vec::Vec<_> = regions[..len]
                .iter()
                .enumerate()
                .filter_map(|(i, region)| (i != omitted).then_some(*region))
                .collect();
            let (image, writes) = rasterize_regions(15, 17, &subset, false);
            assert!(writes.contains(&0));
            let mut report = EyeReport::default();
            assert!(!pattern.verify(&image, 15, 17, false, &mut report));
            assert!(report.mismatched_pixels > 0);
        }
    }
}
