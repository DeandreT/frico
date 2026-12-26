// SPDX-License-Identifier: MIT

use crate::abi::*;

pub fn layout(width: u32, height: u32) -> Option<FricoStereoLayout> {
    if !(64..=16384).contains(&width) || !(64..=16384).contains(&height) || width % 2 != 0 {
        return None;
    }
    let eye = FricoEyeRect {
        x: 0,
        y: 0,
        width: width / 2,
        height,
    };
    Some(FricoStereoLayout {
        surface_width: width,
        surface_height: height,
        left: eye,
        right: FricoEyeRect {
            x: eye.width,
            ..eye
        },
        native_pico4_geometry: width == FRICO_PICO4_SURFACE_WIDTH
            && height == FRICO_PICO4_SURFACE_HEIGHT,
    })
}

pub fn expected(x: u32, y: u32, eye: &FricoEyeRect) -> [u8; 4] {
    let right = x >= eye.width;
    let local_x = if right { x - eye.width } else { x };
    let qx = local_x >= eye.width / 2;
    let qy = y >= eye.height / 2;
    let border = local_x < 4
        || local_x.saturating_add(4) >= eye.width
        || y < 4
        || y.saturating_add(4) >= eye.height;
    if right {
        [
            if border { 96 } else { 32 },
            if qy { 64 } else { 192 },
            if qx { 64 } else { 255 },
            255,
        ]
    } else {
        [
            if qx { 64 } else { 255 },
            if qy { 192 } else { 64 },
            if border { 96 } else { 32 },
            255,
        ]
    }
}

pub fn verify(rgba: &[u8], layout: &FricoStereoLayout, out: &mut FricoRenderResult) -> bool {
    verify_pattern(rgba, layout, out, false)
}

pub(crate) fn verify_pattern(
    rgba: &[u8],
    layout: &FricoStereoLayout,
    out: &mut FricoRenderResult,
    reversed: bool,
) -> bool {
    let (w, h) = (layout.surface_width, layout.surface_height);
    let eye = &layout.left;
    let eye_width = w / 2;
    if self::layout(w, h).is_none()
        || eye.width != eye_width
        || eye.height != h
        || rgba.len() != w as usize * h as usize * 4
    {
        return false;
    }
    *out = FricoRenderResult {
        attempted: true,
        native_pico4_geometry: layout.native_pico4_geometry,
        width: w,
        height: h,
        eye_width,
        eye_height: h,
        total_pixels: u64::from(w) * u64::from(h),
        injected_fault: out.injected_fault,
        error: out.error,
        ..Default::default()
    };
    let eye_pixels = eye_width as usize;
    // Each row has a constant expected color within each border/quadrant
    // span. Check every pixel without recalculating the pattern per pixel.
    let bounds = [0, 4, eye_pixels / 2, eye_pixels - 4, eye_pixels];
    let pixels = rgba.as_chunks::<4>().0;
    for (y, row) in pixels.chunks_exact(w as usize).enumerate() {
        for (eye_index, half) in row.chunks_exact(eye_pixels).enumerate() {
            for (span, bound) in bounds.windows(2).enumerate() {
                let [start, end] = [bound[0], bound[1]];
                let x = eye_index * eye_pixels + start;
                let source_x = (eye_index ^ usize::from(reversed)) * eye_pixels + start;
                let wanted = expected(source_x as u32, y as u32, eye);
                let different = |pixel: &&[u8; 4]| {
                    **pixel != wanted && pixel.iter().zip(wanted).any(|(a, b)| a.abs_diff(b) > 1)
                };
                let run = &half[start..end];
                let bad = run.iter().filter(different).count() as u64;
                let verified = run.len() as u64 - bad;
                if eye_index == 0 {
                    out.left_bad += bad;
                    out.left_verified += verified;
                } else {
                    out.right_bad += bad;
                    out.right_verified += verified;
                }
                if matches!((eye_index, span), (0, 3) | (1, 0)) {
                    out.seam_bad += bad;
                    out.seam_verified += verified;
                }
                if bad != 0
                    && !out.has_first_mismatch
                    && let Some(first) = run.iter().position(|pixel| different(&pixel))
                {
                    out.has_first_mismatch = true;
                    out.first_mismatch_x = (x + first) as u32;
                    out.first_mismatch_y = y as u32;
                    out.first_expected = wanted;
                    out.first_actual = run[first];
                }
            }
        }
    }
    out.verified_pixels = out.left_verified + out.right_verified;
    out.bad_pixels = out.left_bad + out.right_bad;
    out.passed = out.bad_pixels == 0 && out.verified_pixels == out.total_pixels;
    let sample = |x, y| FricoSamplePixel {
        x,
        y,
        rgba: pixels[(y * w + x) as usize],
    };
    out.sample_left_outer = sample(16, 16);
    out.sample_left_seam = sample(eye_width - 1, h / 4);
    out.sample_right_seam = sample(eye_width, h / 4);
    out.sample_right_outer = sample(w - 17, h - 17);
    out.passed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incomplete_or_wrongly_described_readback_cannot_pass() {
        let mut layout = layout(64, 64).unwrap();
        let mut out = FricoRenderResult::default();
        assert!(!verify(&[0; 64 * 64 * 4 - 1], &layout, &mut out));
        assert!(!out.attempted);
        layout.left.width -= 1;
        assert!(!verify(&[0; 64 * 64 * 4], &layout, &mut out));
        assert!(!out.passed);
    }

    #[test]
    fn odd_eye_extent_preserves_tolerance_and_first_seam_mismatch() {
        let layout = layout(66, 65).unwrap();
        let mut image: Vec<_> = (0..65)
            .flat_map(|y| (0..66).map(move |x| expected(x, y, &layout.left)))
            .collect();
        let mut out = FricoRenderResult::default();
        image[33][0] -= 1;
        assert!(verify(image.as_flattened(), &layout, &mut out));
        image[33][0] -= 1;
        image[63][0] -= 2;
        assert!(!verify(image.as_flattened(), &layout, &mut out));
        assert_eq!((out.bad_pixels, out.right_bad, out.seam_bad), (2, 2, 1));
        assert_eq!((out.first_mismatch_x, out.first_mismatch_y), (33, 0));
    }
}
