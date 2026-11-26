#ifndef RD_CODEC_COLOR_H
#define RD_CODEC_COLOR_H

/*
 * Conversão de cor BGRX <-> NV12 (BT.709, faixa completa 0-255).
 *
 * Por que NV12? É o formato de entrada que TODO encoder H.264 aceita (o de
 * hardware inclusive): um plano Y (brilho) em resolução cheia e um plano UV
 * intercalado com metade da resolução nos dois eixos (4:2:0). Isso já corta
 * os dados pela metade antes de comprimir: o olho é bem menos sensível a cor
 * do que a brilho.
 *
 * Por que faixa completa? Os dois lados são nossos (codificamos e
 * decodificamos com esta mesma matriz), então não precisamos da faixa
 * "de TV" 16-235: usar 0-255 dá mais precisão para texto e bordas finas.
 *
 * Aritmética inteira em ponto fixo (coeficientes x 2^14): determinística,
 * sem float no laço quente, e sem deslocar números negativos (comportamento
 * definido pela implementação em C).
 *
 * Layout NV12 (w e h PARES): w*h bytes de Y, seguidos de w*h/2 bytes de UV
 * (U,V,U,V... uma linha UV para cada 2 linhas de Y).
 */

#include <stddef.h>
#include <stdint.h>

static inline size_t rd_nv12_size(uint32_t w, uint32_t h)
{
    return (size_t)w * h + (size_t)w * h / 2;
}

/* bgra: w x h pixels, `stride` bytes por linha. nv12: rd_nv12_size(w, h) bytes. */
void rd_bgra_to_nv12(const uint8_t *bgra, size_t stride, uint32_t w, uint32_t h, uint8_t *nv12);

/* Inversa. O byte X (alfa) de saída vale 255. */
void rd_nv12_to_bgra(const uint8_t *nv12, uint32_t w, uint32_t h, uint8_t *bgra, size_t stride);

#endif /* RD_CODEC_COLOR_H */
