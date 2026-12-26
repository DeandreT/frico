// SPDX-License-Identifier: MIT
// Top 80 rows: projection surround. The VIEW chart occupies [8,248)x[88,184).
enum { WIDTH = 256, HEIGHT = 192, BYTES = WIDTH * HEIGHT * 4 };
static uint32_t chart[2][2][WIDTH * HEIGHT];
static uint32_t words[2][2];

static void patterns(void) {
    FILE *f = fopen("Z:\\challenge", "rb");
    REQUIRE(f && fread(words, 1, sizeof words, f) == sizeof words && !fclose(f));
    for (unsigned phase = 0; phase < 2; ++phase)
        for (unsigned eye = 0; eye < 2; ++eye) {
            for (int y = 0; y < HEIGHT; ++y)
                for (int x = 0; x < WIDTH; ++x) {
                    // Little-endian RGBA8 sRGB. Repeat the edge texels outside each quad.
                    uint32_t color = eye ? 0xff00bc00 : 0xff0000bc;
                    if (y >= 84) {
                        int col = min(7, max(0, x - 8) / 30), row = min(3, max(0, y - 88) / 24);
                        int bit = (words[phase][eye] >> (row * 8 + col)) & 1;
                        color =
                            eye ? (bit ? 0xffbc00bc : 0xff00bcbc) : (bit ? 0xffbcbc00 : 0xffbc0000);
                    }
                    chart[phase][eye][y * WIDTH + x] = color;
                }
        }
}

// Place a front-facing chart a metre along each actual eye's -Z axis.
static XrCompositionLayerQuad quad(XrView v, XrSpace head, XrSwapchain chain, unsigned eye) {
    XrCompositionLayerQuad q = {XR_TYPE_COMPOSITION_LAYER_QUAD};
    q.space = head;
    q.eyeVisibility = eye ? XR_EYE_VISIBILITY_RIGHT : XR_EYE_VISIBILITY_LEFT;
    q.subImage.swapchain = chain;
    q.subImage.imageRect = (XrRect2Di){{8, 88}, {240, 96}};
    q.pose = v.pose;
    XrQuaternionf r = v.pose.orientation;
    q.pose.position.x -= 2 * (r.x * r.z + r.w * r.y);
    q.pose.position.y -= 2 * (r.y * r.z - r.w * r.x);
    q.pose.position.z += 2 * (r.x * r.x + r.y * r.y) - 1;
    q.size.width = (tanf(v.fov.angleRight) - tanf(v.fov.angleLeft)) * .5f;
    q.size.height = (tanf(v.fov.angleUp) - tanf(v.fov.angleDown)) * .5f;
    return q;
}

static int signal_seen(const char *path) {
    if (GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES)
        return 1;
    REQUIRE(GetLastError() == ERROR_FILE_NOT_FOUND);
    return 0;
}

static void publish(const char *path, unsigned n) {
    FILE *f = fopen("Z:\\run\\xr\\pending", "wb");
    REQUIRE(f && fprintf(f, "%u\n", n) > 0 && !fclose(f));
    REQUIRE(MoveFileExA("Z:\\run\\xr\\pending", path, MOVEFILE_REPLACE_EXISTING));
}
