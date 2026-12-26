// SPDX-License-Identifier: MIT
cbuffer Palette : register(b0) { float4 tint; };

float4 vertex(uint id : SV_VertexID) : SV_Position {
    return float4(id == 2 ? 3.0 : -1.0, id == 1 ? 3.0 : -1.0, 0, 1);
}

float4 pixel(float4 position : SV_Position) : SV_Target {
    float2 p = (position.xy - float2(160,120)) / 76;
    float r2 = dot(p,p);
    float2 ring = float2(p.x, 3.2 * (p.y + 0.32 * p.x));
    float q = dot(ring,ring);
    if (q > 1.65 && q < 3.2 && (ring.y > 0 || r2 > 1))
        return float4(tint.brg * (q < 2.7 ? 1.0 : 0.6), 1);
    if (r2 < 1) {
        float3 normal = float3(p, sqrt(1-r2));
        float light = saturate(dot(normal,float3(-0.48,-0.64,0.6)));
        return float4(tint.rgb * (0.18 + 0.82 * light), 1);
    }
    return float4(0.03,0.05,0.09 + position.y/2400,1);
}
