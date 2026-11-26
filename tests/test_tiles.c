#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "rd/codec/tiles.h"
#include "rd_test.h"

enum { W = 150, H = 70 };   /* não múltiplos de 64: força tiles de borda */

static void test_grid_count(rd_test_ctx *ctx)
{
    RD_CHECK(ctx, rd_tiles_grid_count(64, 64) == 1);
    RD_CHECK(ctx, rd_tiles_grid_count(65, 64) == 2);
    RD_CHECK(ctx, rd_tiles_grid_count(1920, 1080) == 30u * 17u);
    RD_CHECK(ctx, rd_tiles_grid_count(W, H) == 3u * 2u);
}

static void test_diff_detects_single_pixel(rd_test_ctx *ctx)
{
    size_t stride = (size_t)W * 4;
    uint8_t *a = calloc(H, stride);
    uint8_t *b = calloc(H, stride);
    RD_REQUIRE(ctx, a != NULL && b != NULL);
    rd_rect out[6];

    size_t n = rd_tiles_diff(NULL, a, stride, W, H, out, 6);   /* primeiro frame: tudo */
    RD_CHECK(ctx, n == 6);
    RD_CHECK(ctx, out[2].x == 128 && out[2].w == 22);          /* tile de borda à direita */
    RD_CHECK(ctx, out[5].y == 64 && out[5].h == 6);            /* canto inferior direito */

    RD_CHECK(ctx, rd_tiles_diff(a, b, stride, W, H, out, 6) == 0);   /* iguais */

    b[(size_t)66 * stride + (size_t)140 * 4 + 1] = 0xFF;       /* pixel (140, 66) */
    n = rd_tiles_diff(a, b, stride, W, H, out, 6);
    RD_CHECK(ctx, n == 1);
    RD_CHECK(ctx, out[0].x == 128 && out[0].y == 64);

    RD_CHECK(ctx, rd_tiles_diff(NULL, a, stride, W, H, out, 2) == 2);   /* respeita max_out */
    free(a);
    free(b);
}

static void test_pack_unpack_copy(rd_test_ctx *ctx)
{
    size_t stride = (size_t)W * 4;
    uint8_t *src = malloc((size_t)H * stride);
    uint8_t *dst = calloc(H, stride);
    RD_REQUIRE(ctx, src != NULL && dst != NULL);
    for (size_t i = 0; i < (size_t)H * stride; i++) {
        src[i] = (uint8_t)(i * 7u);
    }
    rd_rect r = { 128, 64, 22, 6 };
    uint8_t packed[22 * 6 * 4];
    rd_tile_pack(src, stride, r, packed);
    rd_tile_unpack(dst, stride, r, packed);

    int same = 1;
    for (uint16_t y = 0; y < r.h; y++) {
        size_t off = (size_t)(r.y + y) * stride + (size_t)r.x * 4;
        same &= memcmp(src + off, dst + off, (size_t)r.w * 4) == 0;
    }
    RD_CHECK(ctx, same);
    RD_CHECK(ctx, dst[0] == 0);   /* fora do retângulo nada mudou */

    memset(dst, 0, (size_t)H * stride);
    rd_tile_copy(dst, stride, src, stride, (rd_rect){ 0, 0, 64, 64 });
    RD_CHECK(ctx, memcmp(dst, src, 64 * 4) == 0);
    RD_CHECK(ctx, dst[64 * 4] == 0);
    free(src);
    free(dst);
}

static const rd_test_case CASES[] = {
    { "grid_count",               test_grid_count },
    { "diff_detects_single_pixel", test_diff_detects_single_pixel },
    { "pack_unpack_copy",         test_pack_unpack_copy },
};

const rd_test_case *rd_tests_tiles(size_t *count)
{
    *count = sizeof CASES / sizeof CASES[0];
    return CASES;
}
