#include "rd/codec/color.h"

/*
 * BT.709 em ponto fixo (x 16384 = 2^14). Valores exatos da norma:
 *   Y  =  0.2126 R + 0.7152 G + 0.0722 B
 *   Cb = -0.1146 R - 0.3854 G + 0.5    B + 128
 *   Cr =  0.5    R - 0.4542 G - 0.0458 B + 128
 * Cada linha soma exatamente 16384 (Y) ou 0 (Cb/Cr): branco vira Y=255 e
 * cinza vira Cb=Cr=128 sem erro de arredondamento.
 */
enum {
    YR = 3483, YG = 11718, YB = 1183,
    UR = -1877, UG = -6315, UB = 8192,
    VR = 8192, VG = -7441, VB = -751,
    /* Inversa: R = Y + 1.5748 V', G = Y - 0.1873 U' - 0.4681 V', B = Y + 1.8556 U' */
    RV = 25802, GU = 3069, GV = 7669, BU = 30402
};

static inline uint8_t rd_clamp_u8(int32_t v)
{
    return (uint8_t)(v < 0 ? 0 : (v > 255 ? 255 : v));
}

void rd_bgra_to_nv12(const uint8_t *bgra, size_t stride, uint32_t w, uint32_t h, uint8_t *nv12)
{
    uint8_t *yp = nv12;
    uint8_t *uvp = nv12 + (size_t)w * h;

    for (uint32_t y = 0; y < h; y += 2) {   /* duas linhas por vez: uma linha de UV */
        const uint8_t *r0 = bgra + (size_t)y * stride;
        const uint8_t *r1 = r0 + stride;
        uint8_t *y0 = yp + (size_t)y * w;
        uint8_t *y1 = y0 + w;
        uint8_t *uv = uvp + (size_t)(y / 2) * w;

        for (uint32_t x = 0; x < w; x += 2) {
            const uint8_t *a = r0 + (size_t)x * 4, *b = a + 4;
            const uint8_t *c = r1 + (size_t)x * 4, *d = c + 4;
            /* +8192 = arredondar ao invés de truncar (0.5 em ponto fixo). */
            y0[x]     = (uint8_t)((YR * a[2] + YG * a[1] + YB * a[0] + 8192) >> 14);
            y0[x + 1] = (uint8_t)((YR * b[2] + YG * b[1] + YB * b[0] + 8192) >> 14);
            y1[x]     = (uint8_t)((YR * c[2] + YG * c[1] + YB * c[0] + 8192) >> 14);
            y1[x + 1] = (uint8_t)((YR * d[2] + YG * d[1] + YB * d[0] + 8192) >> 14);

            /* Cor do bloco 2x2 = média dos 4 pixels (soma agora, divide no shift). */
            int32_t rs = a[2] + b[2] + c[2] + d[2];
            int32_t gs = a[1] + b[1] + c[1] + d[1];
            int32_t bs = a[0] + b[0] + c[0] + d[0];
            /* Soma 4 pixels (x4) com coeficientes x2^14 => shift de 16. O +128<<16
             * mantém o valor sempre >= 0 antes do shift (ver comentário do header). */
            int32_t u = (UR * rs + UG * gs + UB * bs + (128 << 16) + (1 << 15)) >> 16;
            int32_t v = (VR * rs + VG * gs + VB * bs + (128 << 16) + (1 << 15)) >> 16;
            uv[x] = rd_clamp_u8(u);
            uv[x + 1] = rd_clamp_u8(v);
        }
    }
}

/* Componente de saída: (Y<<14 + termos de cor + arredondamento), deslocado com
 * um viés de 512 para nunca deslocar um número negativo. */
static inline uint8_t rd_out(int32_t y14, int32_t chroma)
{
    return rd_clamp_u8(((y14 + chroma + 8192 + (512 << 14)) >> 14) - 512);
}

void rd_nv12_to_bgra(const uint8_t *nv12, uint32_t w, uint32_t h, uint8_t *bgra, size_t stride)
{
    const uint8_t *yp = nv12;
    const uint8_t *uvp = nv12 + (size_t)w * h;

    for (uint32_t y = 0; y < h; y++) {
        const uint8_t *yl = yp + (size_t)y * w;
        const uint8_t *uv = uvp + (size_t)(y / 2) * w;
        uint8_t *out = bgra + (size_t)y * stride;

        for (uint32_t x = 0; x < w; x += 2) {
            int32_t u = uv[x] - 128, v = uv[x + 1] - 128;
            int32_t cr = RV * v, cg = -GU * u - GV * v, cb = BU * u;   /* comum aos 2 pixels */
            for (uint32_t i = 0; i < 2; i++) {
                int32_t y14 = (int32_t)yl[x + i] << 14;
                uint8_t *px = out + (size_t)(x + i) * 4;
                px[0] = rd_out(y14, cb);
                px[1] = rd_out(y14, cg);
                px[2] = rd_out(y14, cr);
                px[3] = 255;
            }
        }
    }
}
