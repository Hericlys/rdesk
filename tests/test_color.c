#include <stdlib.h>
#include <string.h>

#include "rd/codec/color.h"
#include "rd_test.h"

static int absdiff(int a, int b)
{
    return a > b ? a - b : b - a;
}

static void fill_bgra(uint8_t *px, size_t n, uint8_t b, uint8_t g, uint8_t r)
{
    for (size_t i = 0; i < n; i++) {
        px[i * 4] = b;
        px[i * 4 + 1] = g;
        px[i * 4 + 2] = r;
        px[i * 4 + 3] = 0;
    }
}

/* Cores chapadas: Y/UV exatos nos casos-limite e ida-e-volta com erro <= 2. */
static void test_solid_colors(rd_test_ctx *ctx)
{
    enum { W = 8, H = 4 };
    static const uint8_t colors[][3] = {   /* B, G, R */
        { 0, 0, 0 }, { 255, 255, 255 }, { 128, 128, 128 },
        { 0, 0, 255 }, { 0, 255, 0 }, { 255, 0, 0 }, { 30, 140, 220 },
    };
    uint8_t bgra[W * H * 4], back[W * H * 4], nv12[W * H * 3 / 2];
    for (size_t c = 0; c < sizeof colors / sizeof colors[0]; c++) {
        fill_bgra(bgra, W * H, colors[c][0], colors[c][1], colors[c][2]);
        rd_bgra_to_nv12(bgra, W * 4, W, H, nv12);
        rd_nv12_to_bgra(nv12, W, H, back, W * 4);
        int worst = 0;
        for (size_t i = 0; i < W * H; i++) {
            for (int k = 0; k < 3; k++) {
                int d = absdiff(bgra[i * 4 + (size_t)k], back[i * 4 + (size_t)k]);
                worst = d > worst ? d : worst;
            }
            RD_CHECK(ctx, back[i * 4 + 3] == 255);
        }
        RD_CHECK(ctx, worst <= 2);
    }
    /* Branco = Y 255 e cinza = croma neutro (128), sem erro de arredondamento. */
    fill_bgra(bgra, W * H, 255, 255, 255);
    rd_bgra_to_nv12(bgra, W * 4, W, H, nv12);
    RD_CHECK(ctx, nv12[0] == 255 && nv12[W * H] == 128 && nv12[W * H + 1] == 128);
}

/* O croma de um bloco 2x2 é a média dos quatro pixels. */
static void test_chroma_average(rd_test_ctx *ctx)
{
    uint8_t bgra[2 * 2 * 4], nv12[2 * 2 * 3 / 2], ref[2 * 2 * 3 / 2];
    fill_bgra(bgra, 4, 0, 0, 255);              /* vermelho... */
    fill_bgra(bgra + 8, 2, 0, 0, 0);            /* ...em cima, preto embaixo */
    rd_bgra_to_nv12(bgra, 8, 2, 2, nv12);
    fill_bgra(bgra, 4, 0, 0, 128);              /* média esperada: vermelho pela metade */
    rd_bgra_to_nv12(bgra, 8, 2, 2, ref);
    RD_CHECK(ctx, absdiff(nv12[4], ref[4]) <= 1 && absdiff(nv12[5], ref[5]) <= 1);
    RD_CHECK(ctx, nv12[0] > nv12[2]);           /* Y continua em resolução cheia */
}

/* Stride maior que a largura (linhas com padding) é respeitado. */
static void test_stride(rd_test_ctx *ctx)
{
    enum { W = 4, H = 2, STRIDE = 32 };
    uint8_t bgra[STRIDE * H], back[STRIDE * H], nv12[W * H * 3 / 2];
    memset(bgra, 0xEE, sizeof bgra);            /* lixo no padding */
    for (int y = 0; y < H; y++) {
        fill_bgra(bgra + y * STRIDE, W, 10, 20, 30);
    }
    rd_bgra_to_nv12(bgra, STRIDE, W, H, nv12);
    memset(back, 0, sizeof back);
    rd_nv12_to_bgra(nv12, W, H, back, STRIDE);
    RD_CHECK(ctx, absdiff(back[STRIDE + 2], 30) <= 2);
    RD_CHECK(ctx, back[W * 4] == 0);            /* não escreve no padding */
}

static const rd_test_case CASES[] = {
    { "solid_colors",   test_solid_colors },
    { "chroma_average", test_chroma_average },
    { "stride",         test_stride },
};

const rd_test_case *rd_tests_color(size_t *count)
{
    *count = sizeof CASES / sizeof CASES[0];
    return CASES;
}
