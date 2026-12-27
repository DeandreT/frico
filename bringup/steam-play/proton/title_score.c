// SPDX-License-Identifier: MIT
// Opt-in OpenTTD 16.0 / OpenGFX 8.0 title check. No X calls or pixel output.
#include <stddef.h>
#include <stdint.h>

static uint32_t le32(const uint8_t *p)
{
    return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

// Decode one dense, normal-zoom, indexed GRF v2 sprite.
static int decode(const uint8_t *p, size_t left, uint8_t *dst, size_t size)
{
    size_t written = 0;
    while (left) {
        unsigned code = *p++;
        --left;
        if (code < 128) {
            unsigned n = code ? code : 128;
            if (n > left || n > size - written) return 0;
            left -= n;
            while (n--) dst[written++] = *p++;
        } else {
            if (!left) return 0;
            unsigned back = ((code & 7) << 8) | *p++;
            unsigned n = (263 - code) / 8;
            --left;
            if (!back || back > written || n > size - written) return 0;
            while (n--) {
                dst[written] = dst[written - back];
                ++written;
            }
        }
    }
    return written == size;
}

// Static DOS palette indices used by these two letters, including shading.
static int match(uint8_t index, const uint8_t *bgr)
{
    unsigned rgb = (bgr[2] << 16) | (bgr[1] << 8) | bgr[0];
    switch (index) {
    case 36: return rgb == 0x98845c;
    case 70: return rgb == 0x200400;
    case 195: return rgb == 0xfcb030;
    case 197: return rgb == 0xfcd898;
    default: return -1;
    }
}

// Supply the verified ogfxi_logos.grf and the top 98 or more rows of
// an 800x600 client in little-endian BGRX. Return matches out of 347,
// or -1 for an unsupported input. The caller checks drawable geometry.
int title_score(const uint8_t *grf, size_t length, const uint8_t *pixels,
                size_t bytes, size_t stride)
{
    if (!grf || !pixels || length < 14 || stride < 800 * 4 || bytes / stride < 98)
        return -1;
    size_t pos = le32(grf + 10);
    if (pos > length - 14) return -1;
    pos += 14;
    unsigned letters = 0, samples = 0;
    int hits = 0;
    while (length - pos >= 8) {
        unsigned id = le32(grf + pos);
        size_t n = le32(grf + pos + 4);
        pos += 8;
        if (!id || n > length - pos) return -1;
        const uint8_t *s = grf + pos;
        pos += n;
        if (id != 49 && id != 50) continue;
        unsigned is_p = id == 49;
        unsigned w = is_p ? 22 : 29, h = is_p ? 29 : 36;
        unsigned y_offset = is_p ? 7 : 0;
        if ((letters & (1u << is_p)) || n < 10 || s[0] != 4 || s[1] != 0 ||
            le32(s + 2) != (w << 16 | h) || le32(s + 6) != y_offset << 16)
            return -1;
        letters |= 1u << is_p;
        uint8_t indices[29 * 36];
        if (!decode(s + 10, n - 10, indices, w * h)) return -1;

        // At 800x600 automatic GUI scale is 125%, but sprites stay 1x.
        // The centered O starts at 272. Scale the gap, not the letter width.
        unsigned x = 272 + is_p * (29 + 10 * 125 / 100);
        unsigned y = 50 * 125 / 100 + y_offset;
        for (unsigned i = 0; i < w * h; i += 3) {
            if (!indices[i]) continue;
            int hit = match(indices[i], pixels + (y + i / w) * stride + (x + i % w) * 4);
            if (hit < 0) return -1;
            hits += hit;
            ++samples;
        }
        if (letters == 3) return samples == 347 ? hits : -1;
    }
    return -1;
}
