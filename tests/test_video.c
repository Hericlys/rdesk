/*
 * Vídeo real no Windows: captura DXGI/GDI e H.264 do Media Foundation
 * (encoder de hardware e de software) com ida e volta pelo decoder.
 */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "rd/codec/color.h"
#include "rd/platform/capture.h"
#include "rd/platform/h264.h"
#include "rd/platform/thread.h"
#include "rd_test.h"

enum { VW = 640, VH = 360, FRAMES = 30 };

static void test_capture(rd_test_ctx *ctx)
{
    rd_capture *cap = NULL;
    RD_REQUIRE(ctx, rd_capture_create(&cap) == RD_OK);
    rd_frame f;
    rd_err err = RD_ERR_TIMEOUT;
    for (int i = 0; i < 20 && err == RD_ERR_TIMEOUT; i++) {
        err = rd_capture_frame(cap, &f);
    }
    if (RD_CHECK(ctx, err == RD_OK)) {
        RD_CHECK(ctx, f.width > 0 && f.height > 0 && f.pixels != NULL);
        printf("      captura: %s %ux%u\n", rd_capture_backend(cap), f.width, f.height);
        /* O PRIMEIRO frame já tem que ter a imagem: com a tela parada não vem outro
         * (bug real encontrado: o 1º frame do DXGI pode vir preto). */
        int nonzero = 0;
        for (size_t i = 0; i < (size_t)f.height * f.stride && !nonzero; i += 4093) {
            nonzero = f.pixels[i] != 0;
        }
        RD_CHECK(ctx, nonzero);
        /* Frames seguidos sem mudança custam quase nada no DXGI (timeout 0). */
        uint64_t t0 = rd_time_ms();
        for (int i = 0; i < 10; i++) {
            RD_CHECK(ctx, rd_capture_frame(cap, &f) == RD_OK);
        }
        printf("      10 capturas: %llu ms\n", (unsigned long long)(rd_time_ms() - t0));
    }
    rd_capture_destroy(&cap);
    RD_CHECK(ctx, cap == NULL);
}

/* Cena sintética: degradê + texto falso (listras finas) + um bloco que anda. */
static void draw_scene(uint8_t *bgra, int frame)
{
    for (int y = 0; y < VH; y++) {
        for (int x = 0; x < VW; x++) {
            uint8_t *p = bgra + ((size_t)y * VW + (size_t)x) * 4;
            p[0] = (uint8_t)(x * 255 / VW);
            p[1] = (uint8_t)(y * 255 / VH);
            p[2] = (uint8_t)((y / 4) % 2 ? 40 : 200);
            p[3] = 255;
        }
    }
    int bx = 20 + frame * 12;
    for (int y = 100; y < 180; y++) {
        for (int x = bx; x < bx + 80 && x < VW; x++) {
            uint8_t *p = bgra + ((size_t)y * VW + (size_t)x) * 4;
            p[0] = p[1] = p[2] = 250;
        }
    }
}

static double psnr_y(const uint8_t *a, const uint8_t *b)
{
    double se = 0;
    for (size_t i = 0; i < (size_t)VW * VH; i++) {
        double d = (double)a[i] - (double)b[i];
        se += d * d;
    }
    double mse = se / ((double)VW * (double)VH);
    return mse == 0 ? 99.0 : 10.0 * log10(255.0 * 255.0 / mse);
}

static void roundtrip(rd_test_ctx *ctx, bool allow_hw)
{
    rd_h264_enc_params p = { .width = VW, .height = VH, .fps = 30, .bitrate_kbps = 4000,
                             .allow_hw = allow_hw };
    rd_h264_enc *enc = NULL;
    rd_h264_dec *dec = NULL;
    rd_err err = rd_h264_enc_create(&p, &enc);
    if (allow_hw && err != RD_OK) {
        printf("      sem encoder de hardware utilizável: pulando\n");
        return;
    }
    RD_REQUIRE(ctx, err == RD_OK);
    printf("      encoder: %s (%s)\n", rd_h264_enc_name(enc), rd_h264_enc_is_hw(enc) ? "HW" : "SW");
    RD_REQUIRE(ctx, rd_h264_dec_create(&dec) == RD_OK);

    size_t nv = rd_nv12_size(VW, VH), cap = nv + 65536;
    uint8_t *bgra = malloc((size_t)VW * VH * 4), *src = malloc(nv), *dst = malloc(nv);
    uint8_t *bits = malloc(cap);
    RD_REQUIRE(ctx, bgra && src && dst && bits);

    int outputs = 0, decoded = 0, keys = 0;
    size_t total = 0;
    double worst = 99.0;
    uint64_t t0 = rd_time_ms();
    for (int i = 0; i < FRAMES; i++) {
        draw_scene(bgra, i);
        rd_bgra_to_nv12(bgra, (size_t)VW * 4, VW, VH, src);
        size_t len = 0;
        bool key = false;
        bool force = (i == 0 || i == FRAMES / 2);   /* início + um pedido no meio */
        if (!RD_CHECK(ctx, rd_h264_enc_encode(enc, src, force, bits, cap, &len, &key) == RD_OK)) {
            break;
        }
        if (len == 0) {
            continue;
        }
        outputs++;
        total += len;
        keys += key;
        if (i == 0) {
            RD_CHECK(ctx, key);   /* o primeiro frame tem que ser keyframe */
        }
        bool got = false;
        if (!RD_CHECK(ctx, rd_h264_dec_decode(dec, bits, len, dst, VW, VH, &got) == RD_OK)) {
            break;
        }
        if (got) {
            decoded++;
            if (decoded == outputs) {   /* sem atraso: compara com o frame que acabou de entrar */
                double q = psnr_y(src, dst);
                worst = q < worst ? q : worst;
            }
        }
    }
    uint64_t ms = rd_time_ms() - t0;
    printf("      %d frames -> %d saídas, %d decodificados, %d keyframes, %zu KiB, pior PSNR %.1f dB, %llu ms\n",
           FRAMES, outputs, decoded, keys, total / 1024, worst, (unsigned long long)ms);
    /* Baixa latência: praticamente 1 saída por entrada, e o decoder acompanha. */
    RD_CHECK(ctx, outputs >= FRAMES - 2);
    RD_CHECK(ctx, decoded >= outputs - 1);
    RD_CHECK(ctx, keys >= 2);            /* o keyframe pedido no meio veio */
    RD_CHECK(ctx, worst > 30.0);         /* qualidade boa (30 dB = sem artefatos visíveis) */

    free(bgra);
    free(src);
    free(dst);
    free(bits);
    rd_h264_dec_destroy(&dec);
    rd_h264_enc_destroy(&enc);
    RD_CHECK(ctx, enc == NULL && dec == NULL);
}

static void test_h264_software(rd_test_ctx *ctx)
{
    roundtrip(ctx, false);
}

static void test_h264_hardware(rd_test_ctx *ctx)
{
    roundtrip(ctx, true);
}

/* Um decoder novo consegue entrar no meio do stream a partir de um keyframe
 * pedido (é o que acontece quando o viewer pede keyframe depois de um erro). */
static void test_h264_join_at_keyframe(rd_test_ctx *ctx)
{
    rd_h264_enc_params p = { .width = VW, .height = VH, .fps = 30, .bitrate_kbps = 4000 };
    rd_h264_enc *enc = NULL;
    rd_h264_dec *dec = NULL;
    RD_REQUIRE(ctx, rd_h264_enc_create(&p, &enc) == RD_OK);
    size_t nv = rd_nv12_size(VW, VH), cap = nv + 65536;
    uint8_t *bgra = malloc((size_t)VW * VH * 4), *src = malloc(nv), *dst = malloc(nv);
    uint8_t *bits = malloc(cap);
    RD_REQUIRE(ctx, bgra && src && dst && bits);
    bool got_any = false;
    for (int i = 0; i < 8; i++) {
        draw_scene(bgra, i);
        rd_bgra_to_nv12(bgra, (size_t)VW * 4, VW, VH, src);
        size_t len = 0;
        bool key = false;
        RD_CHECK(ctx, rd_h264_enc_encode(enc, src, i == 0 || i == 5, bits, cap, &len, &key) == RD_OK);
        if (i == 5) {
            RD_CHECK(ctx, key);
            RD_REQUIRE(ctx, rd_h264_dec_create(&dec) == RD_OK);   /* decoder "atrasado" */
        }
        if (dec != NULL && len > 0) {
            bool got = false;
            RD_CHECK(ctx, rd_h264_dec_decode(dec, bits, len, dst, VW, VH, &got) == RD_OK);
            got_any = got_any || got;
        }
    }
    RD_CHECK(ctx, got_any);
    RD_CHECK(ctx, psnr_y(src, dst) > 30.0);
    free(bgra);
    free(src);
    free(dst);
    free(bits);
    rd_h264_dec_destroy(&dec);
    rd_h264_enc_destroy(&enc);
}

/* Lixo na entrada do decoder vira erro tratável, não crash. */
static void test_h264_garbage(rd_test_ctx *ctx)
{
    rd_h264_dec *dec = NULL;
    RD_REQUIRE(ctx, rd_h264_dec_create(&dec) == RD_OK);
    uint8_t junk[4096];
    for (size_t i = 0; i < sizeof junk; i++) {
        junk[i] = (uint8_t)(i * 37u + 11u);
    }
    uint8_t *dst = malloc(rd_nv12_size(VW, VH));
    RD_REQUIRE(ctx, dst != NULL);
    bool got = false;
    rd_err err = rd_h264_dec_decode(dec, junk, sizeof junk, dst, VW, VH, &got);
    RD_CHECK(ctx, !got);
    RD_CHECK(ctx, err == RD_OK || err == RD_ERR_PROTOCOL);
    free(dst);
    rd_h264_dec_destroy(&dec);
}

/* Medição (não falha): custo por frame do encoder em 1080p, HW vs SW. */
static void bench_1080p(bool allow_hw)
{
    enum { BW = 1920, BH = 1080, N = 30 };
    rd_h264_enc_params p = { .width = BW, .height = BH, .fps = 30, .bitrate_kbps = 8000,
                             .allow_hw = allow_hw };
    rd_h264_enc *enc = NULL;
    if (rd_h264_enc_create(&p, &enc) != RD_OK) {
        return;
    }
    size_t nv = rd_nv12_size(BW, BH), cap = nv + 65536;
    uint8_t *src = malloc(nv), *bits = malloc(cap);
    if (src != NULL && bits != NULL) {
        uint64_t worst = 0, t0 = rd_time_ms();
        size_t bytes = 0;
        for (int i = 0; i < N; i++) {
            for (size_t k = 0; k < nv; k++) {
                src[k] = (uint8_t)(k * 7u + (size_t)i * 13u);   /* muda tudo: pior caso */
            }
            uint64_t f0 = rd_time_ms();
            size_t len = 0;
            bool key = false;
            rd_h264_enc_encode(enc, src, i == 0, bits, cap, &len, &key);
            uint64_t dt = rd_time_ms() - f0;
            worst = dt > worst ? dt : worst;
            bytes += len;
        }
        printf("      1080p %s: %.1f ms/frame (pior %llu ms), %zu KiB/frame\n",
               rd_h264_enc_is_hw(enc) ? "HW" : "SW",
               (double)(rd_time_ms() - t0) / (double)N, (unsigned long long)worst, bytes / N / 1024);
    }
    free(src);
    free(bits);
    rd_h264_enc_destroy(&enc);
}

static void test_h264_bench(rd_test_ctx *ctx)
{
    (void)ctx;
    bench_1080p(false);
    bench_1080p(true);
}

static const rd_test_case CASES[] = {
    { "capture",              test_capture },
    { "h264_software",        test_h264_software },
    { "h264_hardware",        test_h264_hardware },
    { "h264_join_at_keyframe", test_h264_join_at_keyframe },
    { "h264_garbage",         test_h264_garbage },
    { "h264_bench",           test_h264_bench },
};

const rd_test_case *rd_tests_video(size_t *count)
{
    *count = sizeof CASES / sizeof CASES[0];
    return CASES;
}
