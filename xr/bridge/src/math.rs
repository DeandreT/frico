// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors

use crate::types::{Quat, Vec3};

// Use the fixture's libm, as the existing C ABI did. The Rust object
// has no libc-specific runtime dependency of its own.
#[link(name = "m")]
unsafe extern "C" {
    #[link_name = "sin"]
    fn libm_sin(value: f64) -> f64;
    #[link_name = "cos"]
    fn libm_cos(value: f64) -> f64;
    #[link_name = "sqrt"]
    fn libm_sqrt(value: f64) -> f64;
    #[cfg(target_arch = "aarch64")]
    #[link_name = "fma"]
    fn libm_fma(a: f64, b: f64, c: f64) -> f64;
}

pub fn sin(value: f64) -> f64 {
    // SAFETY: libm accepts any double and does not dereference caller memory.
    unsafe { libm_sin(value) }
}

pub fn cos(value: f64) -> f64 {
    // SAFETY: libm accepts any double and does not dereference caller memory.
    unsafe { libm_cos(value) }
}

pub fn sqrt(value: f64) -> f64 {
    // SAFETY: libm accepts any double and does not dereference caller memory.
    unsafe { libm_sqrt(value) }
}

// The established AArch64 C build contracts multiply/add expressions. Match
// those rounding and overflow points; the native x86-64 build rounds twice.
#[cfg(target_arch = "aarch64")]
pub fn mul_add(a: f64, b: f64, c: f64) -> f64 {
    // SAFETY: libm takes only floating-point values, including non-finite values.
    unsafe { libm_fma(a, b, c) }
}

#[cfg(not(target_arch = "aarch64"))]
pub fn mul_add(a: f64, b: f64, c: f64) -> f64 {
    a * b + c
}

impl From<[f64; 3]> for Vec3 {
    fn from([x, y, z]: [f64; 3]) -> Self {
        Self { x, y, z }
    }
}

impl Vec3 {
    pub fn finite(self) -> bool {
        self.x.is_finite() && self.y.is_finite() && self.z.is_finite()
    }

    pub fn cross(self, rhs: Self) -> Self {
        Self {
            x: mul_add(self.y, rhs.z, -(self.z * rhs.y)),
            y: mul_add(self.z, rhs.x, -(self.x * rhs.z)),
            z: mul_add(self.x, rhs.y, -(self.y * rhs.x)),
        }
    }

    pub fn length(self) -> f64 {
        sqrt(mul_add(
            self.z,
            self.z,
            mul_add(self.x, self.x, self.y * self.y),
        ))
    }
}

impl core::ops::Add for Vec3 {
    type Output = Self;

    fn add(self, rhs: Self) -> Self {
        Self {
            x: self.x + rhs.x,
            y: self.y + rhs.y,
            z: self.z + rhs.z,
        }
    }
}

impl core::ops::Mul<f64> for Vec3 {
    type Output = Self;

    fn mul(self, rhs: f64) -> Self {
        Self {
            x: self.x * rhs,
            y: self.y * rhs,
            z: self.z * rhs,
        }
    }
}

impl Quat {
    pub const IDENTITY: Self = Self {
        x: 0.0,
        y: 0.0,
        z: 0.0,
        w: 1.0,
    };

    pub fn finite(self) -> bool {
        self.x.is_finite() && self.y.is_finite() && self.z.is_finite() && self.w.is_finite()
    }

    pub fn norm_squared(self) -> f64 {
        let xy = mul_add(self.x, self.x, self.y * self.y);
        mul_add(self.w, self.w, mul_add(self.z, self.z, xy))
    }

    pub fn normalized(self) -> Option<Self> {
        let norm_squared = self.norm_squared();
        if !norm_squared.is_finite() || norm_squared <= 1e-18 {
            return None;
        }
        let inverse = 1.0 / sqrt(norm_squared);
        Some(Self {
            x: self.x * inverse,
            y: self.y * inverse,
            z: self.z * inverse,
            w: self.w * inverse,
        })
    }

    pub fn rotate(self, vector: Vec3) -> Vec3 {
        let imaginary = Vec3 {
            x: self.x,
            y: self.y,
            z: self.z,
        };
        let cross = imaginary.cross(vector);
        let second = imaginary.cross(cross);
        Vec3 {
            x: mul_add(2.0, mul_add(self.w, cross.x, second.x), vector.x),
            y: mul_add(2.0, mul_add(self.w, cross.y, second.y), vector.y),
            z: mul_add(2.0, mul_add(self.w, cross.z, second.z), vector.z),
        }
    }
}

impl core::ops::Mul for Quat {
    type Output = Self;

    fn mul(self, rhs: Self) -> Self {
        Self {
            x: mul_add(
                -self.z,
                rhs.y,
                mul_add(self.y, rhs.z, mul_add(self.w, rhs.x, self.x * rhs.w)),
            ),
            y: mul_add(
                self.z,
                rhs.x,
                mul_add(self.y, rhs.w, mul_add(self.w, rhs.y, -(self.x * rhs.z))),
            ),
            z: mul_add(
                self.z,
                rhs.w,
                mul_add(-self.y, rhs.x, mul_add(self.w, rhs.z, self.x * rhs.y)),
            ),
            w: mul_add(
                -self.z,
                rhs.z,
                mul_add(-self.y, rhs.y, mul_add(self.w, rhs.w, -(self.x * rhs.x))),
            ),
        }
    }
}
