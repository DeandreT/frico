// SPDX-License-Identifier: MIT
//! LOCAL projection with real background outside the simulated HMD frustum.
use crate::abi::*;

const GUARD_REFERENCE: [u32; 4] = [340, 383, 216, 240];

#[derive(Default, Debug, serde::Serialize)]
pub struct Projection {
    pub view_pose: [f32; 7],
    pub view_fov: [f32; 4],
    pub quad_pose: [f32; 7],
    pub size: [f32; 2],
    pub visibility: i32,
    pub local_space: bool,
    pub view_space: bool,
    pub background: [i32; 7],
    pub chart: [i32; 7],
    located_pose: [f32; 7],
    located_fov: [f32; 4],
    pub submitted_pose: [f32; 7],
    pub submitted_fov: [f32; 4],
}

pub fn angles(f: XrFovf) -> [f32; 4] {
    [f.angleLeft, f.angleRight, f.angleUp, f.angleDown]
}
pub fn pose(p: XrPosef) -> [f32; 7] {
    let q = p.orientation;
    let t = p.position;
    [q.x, q.y, q.z, q.w, t.x, t.y, t.z]
}

// Extend the tangent plane on each side of the original challenge rectangle.
// Y runs down in the image. The old odd-height margins were 251 and 253.
fn extend(first: f64, last: f64, old: [u32; 2], new: [u32; 2], length: u32) -> [f32; 2] {
    let span = (last - first) / f64::from(length);
    let start = first + span * f64::from(old[0]);
    let pitch = span * f64::from(old[1]) / f64::from(new[1]);
    let edge = start - pitch * f64::from(new[0]);
    [
        edge.atan() as f32,
        (edge + pitch * f64::from(length)).atan() as f32,
    ]
}

pub fn project(mut views: [XrView; 2], out: &mut [Projection; 2]) -> Option<[XrView; 2]> {
    let a = 42.5_f64.to_radians().tan();
    let b = a * 14.0 / 13.0;
    let [x, y, w, h] = GUARD_REFERENCE;
    for (v, record) in views.iter_mut().zip(out) {
        record.located_pose = pose(v.pose);
        record.located_fov = angles(v.fov);
        let t = record.located_fov.map(|v| f64::from(v).tan());
        if !crate::xr_values::pose_valid(v.pose)
            || record
                .located_fov
                .iter()
                .any(|v| !v.is_finite() || v.abs() >= std::f32::consts::FRAC_PI_2)
            || t.iter()
                .zip([-a, a, b, -b])
                .any(|(got, want)| (got - want).abs() > 1e-5)
        {
            return None;
        }
        let [angle_left, angle_right] = extend(t[0], t[1], [224, 448], [x, w], 896);
        let [angle_up, angle_down] = extend(t[2], t[3], [251, 503], [y, h], 1007);
        v.fov = XrFovf {
            angleLeft: angle_left,
            angleRight: angle_right,
            angleUp: angle_up,
            angleDown: angle_down,
        };
    }
    Some(views)
}

// The quad normal is +Z. Compose a one-metre, front-facing chart
// with the actual eye pose, preserving the original asymmetric Y margins.
pub fn quad(
    view: XrView,
    space: XrSpace,
    handle: XrSwapchain,
    eye: usize,
) -> XrCompositionLayerQuad {
    let [left, right, up, down] = angles(view.fov).map(f32::tan);
    let dy = up - (up - down) * 502.5 / 1007.;
    let dx = (left + right) * 0.5;
    let mut p = view.pose;
    let [x, y, z, w, ..] = pose(p);
    let tx = 2. * (-y - z * dy);
    let ty = 2. * (z * dx + x);
    let tz = 2. * (x * dy - y * dx);
    p.position.x += dx + w * tx + y * tz - z * ty;
    p.position.y += dy + w * ty + z * tx - x * tz;
    p.position.z += -1. + w * tz + x * ty - y * tx;
    XrCompositionLayerQuad {
        type_: XR_TYPE_COMPOSITION_LAYER_QUAD,
        space,
        pose: p,
        size: XrExtent2Df {
            width: (right - left) * 0.5,
            height: (up - down) * 503. / 1007.,
        },
        eyeVisibility: if eye == 0 {
            XR_EYE_VISIBILITY_LEFT
        } else {
            XR_EYE_VISIBILITY_RIGHT
        },
        subImage: XrSwapchainSubImage {
            swapchain: handle,
            imageRect: XrRect2Di {
                offset: XrOffset2Di { x: 224, y: 500 },
                extent: XrExtent2Di {
                    width: 448,
                    height: 503,
                },
            },
            imageArrayIndex: 0,
        },
        ..Default::default()
    }
}

// OpenXR subimages refer to the last release on their swapchain. Resolve
// against that release by handle; never serialize process-local pointers.
pub fn subimage(
    sub: XrSwapchainSubImage,
    swaps: &[crate::lifecycle::Swapchain; 2],
    releases: [Option<[u32; 2]>; 2],
) -> [i32; 7] {
    let slot = swaps.iter().position(|s| s.handle == sub.swapchain);
    let [eye, index] = slot.and_then(|i| releases[i]).unwrap_or([u32::MAX; 2]);
    let r = sub.imageRect;
    [
        eye as i32,
        index as i32,
        sub.imageArrayIndex as i32,
        r.offset.x,
        r.offset.y,
        r.extent.width,
        r.extent.height,
    ]
}

#[cfg(test)]
#[test]
fn pinned_geometry_keeps_poses_and_all_phase_clearance() {
    let mut views = [XrView::default(); 2];
    for (i, v) in views.iter_mut().enumerate() {
        v.pose.orientation.w = 1.;
        v.pose.position.x = if i == 0 { -0.0315 } else { 0.0315 };
        let b = (42.5_f32.to_radians().tan() * 14. / 13.).atan();
        v.fov = XrFovf {
            angleLeft: -42.5_f32.to_radians(),
            angleRight: 42.5_f32.to_radians(),
            angleUp: b,
            angleDown: -b,
        };
    }
    let mut records = [Projection::default(), Projection::default()];
    let output = project(views, &mut records).unwrap();
    for (v, original) in output.iter().zip(views) {
        assert_eq!(pose(v.pose), pose(original.pose));
        for (got, want) in angles(v.fov)
            .iter()
            .zip([-1.900539, 1.900539, 2.068113, -2.068300])
        {
            assert!((got.tan() - want).abs() < 1e-5)
        }
    }
    for bad in [
        f32::NAN,
        0.,
        1.,
        std::f32::consts::PI + 42.5_f32.to_radians(),
    ] {
        views[1].fov.angleRight = bad;
        assert!(project(views, &mut records).is_none());
    }
}

#[cfg(test)]
#[test]
fn chart_tracks_the_located_eye_and_odd_grid() {
    let mut v = XrView::default();
    v.pose.orientation.w = 1.;
    v.pose.position.x = -0.0315;
    v.fov = XrFovf {
        angleLeft: -0.7417649,
        angleRight: 0.7417649,
        angleUp: 0.7787636,
        angleDown: -0.7787636,
    };
    let q = quad(v, core::ptr::null_mut(), core::ptr::null_mut(), 0);
    assert_eq!(q.pose.position.x, -0.0315);
    assert!((q.pose.position.y - 2. * 0.9868182 / 1007.).abs() < 1e-6);
    assert_eq!(q.pose.position.z, -1.);
    assert!((q.size.width - 0.9163312).abs() < 1e-6);
    assert!((q.size.height - 0.9868182 * 1006. / 1007.).abs() < 1e-6);
    v.pose.orientation.y = std::f32::consts::FRAC_1_SQRT_2;
    v.pose.orientation.w = v.pose.orientation.y;
    let rotated = quad(v, core::ptr::null_mut(), core::ptr::null_mut(), 0);
    assert!((rotated.pose.position.x + 1.0315).abs() < 1e-6);
    assert!(rotated.pose.position.z.abs() < 1e-6);
}
