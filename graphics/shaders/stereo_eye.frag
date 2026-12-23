// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Deandre Thomas and Frico contributors
//
// Deterministic synthetic per-eye stereo test pattern in memory only.
// Encodes eye identity (left vs right), quadrant orientation, and a 4-pixel
// eye border/center-seam marker using exact integer pixel coordinates so
// side-by-side routing errors, eye swaps, Y flips, or cross-eye scissor leaks
// fail readback deterministically across Turnip and Mesa lavapipe.
#version 450

layout(push_constant) uniform EyeParams {
    uint eye_id; // 0 = left eye [0, eye_w), 1 = right eye [eye_w, 2*eye_w)
    uint eye_x;  // horizontal pixel origin of this eye in the stereo surface
    uint eye_w;  // width of one eye in pixels (2160 native on PICO 4)
    uint eye_h;  // height of one eye in pixels (2160 native on PICO 4)
} pc;

layout(location = 0) out vec4 out_color;

void main() {
    uint lx = uint(gl_FragCoord.x) - pc.eye_x;
    uint ly = uint(gl_FragCoord.y);
    bool qx = (lx >= (pc.eye_w / 2u));
    bool qy = (ly >= (pc.eye_h / 2u));
    bool border = (lx < 4u) || (lx + 4u >= pc.eye_w) || (ly < 4u) || (ly + 4u >= pc.eye_h);

    uvec4 rgba;
    if (pc.eye_id == 0u) {
        // Left eye: red-dominant quadrants, low blue (32), seam/border blue (96)
        rgba = uvec4(
            qx ? 64u : 255u,
            qy ? 192u : 64u,
            border ? 96u : 32u,
            255u
        );
    } else {
        // Right eye: blue-dominant quadrants, low red (32), seam/border red (96)
        rgba = uvec4(
            border ? 96u : 32u,
            qy ? 64u : 192u,
            qx ? 64u : 255u,
            255u
        );
    }
    out_color = vec4(rgba) / 255.0;
}
