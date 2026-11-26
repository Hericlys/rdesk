#ifndef RD_CODEC_TILES_H
#define RD_CODEC_TILES_H

/*
 * Divisão da tela em tiles e detecção de mudanças.
 *
 * Em uso normal de desktop, a maior parte da tela não muda entre frames
 * (só o cursor, um texto digitado, um relógio). Comparar a tela em blocos de
 * 64x64 e enviar só os blocos alterados reduz o tráfego em 10-100x, sem
 * nenhum codec complexo. É a base do M1; o H.264 (M3) entra depois.
 *
 * Formato de pixel: 32 bits BGRX (o nativo do Windows/GDI), 4 bytes/pixel.
 * Todas as funções são puras: não alocam e não guardam estado.
 */

#include <stddef.h>
#include <stdint.h>

enum {
    RD_TILE_SIZE = 64,
    RD_BYTES_PER_PIXEL = 4,
    RD_MAX_SCREEN_DIM = 16384
};

typedef struct rd_rect {
    uint16_t x, y, w, h;
} rd_rect;

static inline size_t rd_rect_bytes(rd_rect r)
{
    return (size_t)r.w * r.h * RD_BYTES_PER_PIXEL;
}

/* Quantidade de tiles na grade (tiles da borda podem ser menores). */
size_t rd_tiles_grid_count(uint32_t width, uint32_t height);

/*
 * Escreve em `out` os tiles em que `cur` difere de `prev` e retorna quantos.
 * prev == NULL marca todos como alterados (primeiro frame / troca de resolução).
 * `out` deve ter espaço para rd_tiles_grid_count(width, height) itens.
 */
size_t rd_tiles_diff(const uint8_t *prev, const uint8_t *cur, size_t stride,
                     uint32_t width, uint32_t height, rd_rect *out, size_t max_out);

/* Copia o retângulo r de src para a MESMA posição em dst (frames do mesmo tamanho). */
void rd_tile_copy(uint8_t *dst, size_t dst_stride, const uint8_t *src, size_t src_stride, rd_rect r);

/* Empacota o retângulo r do frame num bloco contíguo (r.w * 4 bytes por linha). */
void rd_tile_pack(const uint8_t *frame, size_t stride, rd_rect r, uint8_t *out);

/* Operação inversa de rd_tile_pack. */
void rd_tile_unpack(uint8_t *frame, size_t stride, rd_rect r, const uint8_t *in);

#endif /* RD_CODEC_TILES_H */
