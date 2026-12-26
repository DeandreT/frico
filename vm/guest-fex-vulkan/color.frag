// SPDX-License-Identifier: MIT
#version 450
layout(push_constant) uniform Color { uint rgba; } color;
layout(location = 0) out uvec4 pixel;
void main() {
    pixel = (uvec4(color.rgba) >> uvec4(0, 8, 16, 24)) & 255u;
}
