#include "rd/codec/tiles.h"

#include <string.h>

static inline uint32_t rd_div_ceil(uint32_t a, uint32_t b)
{
    return (a + b - 1) / b;
}

size_t rd_tiles_grid_count(uint32_t width, uint32_t height)
{
    return (size_t)rd_div_ceil(width, RD_TILE_SIZE) * rd_div_ceil(height, RD_TILE_SIZE);
}

/* Compara linha a linha e para na primeira diferença: um tile alterado
 * costuma ser detectado nas primeiras linhas, sem ler o bloco inteiro. */
static int rd_tile_differs(const uint8_t *prev, const uint8_t *cur, size_t stride, rd_rect r)
{
    size_t offset = (size_t)r.y * stride + (size_t)r.x * RD_BYTES_PER_PIXEL;
    size_t row_bytes = (size_t)r.w * RD_BYTES_PER_PIXEL;
    for (uint16_t row = 0; row < r.h; row++) {
        if (memcmp(prev + offset, cur + offset, row_bytes) != 0) {
            return 1;
        }
        offset += stride;
    }
    return 0;
}

size_t rd_tiles_diff(const uint8_t *prev, const uint8_t *cur, size_t stride,
                     uint32_t width, uint32_t height, rd_rect *out, size_t max_out)
{
    size_t n = 0;
    for (uint32_t y = 0; y < height; y += RD_TILE_SIZE) {
        for (uint32_t x = 0; x < width; x += RD_TILE_SIZE) {
            rd_rect r = {
                .x = (uint16_t)x,
                .y = (uint16_t)y,
                .w = (uint16_t)(width - x < RD_TILE_SIZE ? width - x : RD_TILE_SIZE),
                .h = (uint16_t)(height - y < RD_TILE_SIZE ? height - y : RD_TILE_SIZE),
            };
            if (prev == NULL || rd_tile_differs(prev, cur, stride, r)) {
                if (n == max_out) {
                    return n;   /* nunca escreve além do espaço dado */
                }
                out[n++] = r;
            }
        }
    }
    return n;
}

void rd_tile_copy(uint8_t *dst, size_t dst_stride, const uint8_t *src, size_t src_stride, rd_rect r)
{
    size_t row_bytes = (size_t)r.w * RD_BYTES_PER_PIXEL;
    size_t col = (size_t)r.x * RD_BYTES_PER_PIXEL;
    for (uint16_t row = 0; row < r.h; row++) {
        size_t y = (size_t)r.y + row;
        memcpy(dst + y * dst_stride + col, src + y * src_stride + col, row_bytes);
    }
}

void rd_tile_pack(const uint8_t *frame, size_t stride, rd_rect r, uint8_t *out)
{
    size_t row_bytes = (size_t)r.w * RD_BYTES_PER_PIXEL;
    const uint8_t *src = frame + (size_t)r.y * stride + (size_t)r.x * RD_BYTES_PER_PIXEL;
    for (uint16_t row = 0; row < r.h; row++) {
        memcpy(out, src, row_bytes);
        out += row_bytes;
        src += stride;
    }
}

void rd_tile_unpack(uint8_t *frame, size_t stride, rd_rect r, const uint8_t *in)
{
    size_t row_bytes = (size_t)r.w * RD_BYTES_PER_PIXEL;
    uint8_t *dst = frame + (size_t)r.y * stride + (size_t)r.x * RD_BYTES_PER_PIXEL;
    for (uint16_t row = 0; row < r.h; row++) {
        memcpy(dst, in, row_bytes);
        in += row_bytes;
        dst += stride;
    }
}
