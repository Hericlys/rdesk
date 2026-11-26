#ifndef RD_PLATFORM_H264_H
#define RD_PLATFORM_H264_H

/*
 * Encoder e decoder H.264 do sistema operacional.
 * Windows: Media Foundation. O encoder tenta primeiro o de HARDWARE (Intel
 * Quick Sync, NVIDIA NVENC, AMD AMF, expostos pelo driver) e cai para o
 * encoder de software da Microsoft. O decoder é o da Microsoft.
 *
 * Formato: entrada/saída de imagem em NV12 (rd/codec/color.h); bitstream
 * H.264 "Annex B" (com start codes 00 00 00 01), sem B-frames e em modo de
 * baixa latência: 1 frame entra, 1 frame sai, sem fila interna.
 *
 * Threads: cada objeto é usado por UMA thread, a mesma que o criou e o
 * destrói (o COM é inicializado por thread).
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "rd/base/err.h"

typedef struct rd_h264_enc rd_h264_enc;
typedef struct rd_h264_dec rd_h264_dec;

typedef struct rd_h264_enc_params {
    uint32_t width, height;    /* PARES */
    uint32_t fps;
    uint32_t bitrate_kbps;     /* taxa média (CBR) */
    bool allow_hw;             /* false = só software (testes, diagnóstico) */
} rd_h264_enc_params;

/* Posse: o chamador libera com rd_h264_enc_destroy() NA MESMA THREAD. */
rd_err rd_h264_enc_create(const rd_h264_enc_params *p, rd_h264_enc **out);
void   rd_h264_enc_destroy(rd_h264_enc **enc);
bool   rd_h264_enc_is_hw(const rd_h264_enc *enc);
/* Nome do encoder (ex.: "Intel Quick Sync..."), UTF-8, para log/diagnóstico. */
const char *rd_h264_enc_name(const rd_h264_enc *enc);

/*
 * Codifica um frame NV12 (width x height). force_key pede um keyframe (IDR):
 * usado no começo, ao trocar de resolução e quando o viewer pede.
 * Saída: *out_len = 0 se o encoder ainda não entregou nada (raro em baixa
 * latência). RD_ERR_FULL se não coube em cap.
 */
rd_err rd_h264_enc_encode(rd_h264_enc *enc, const uint8_t *nv12, bool force_key,
                          uint8_t *out, size_t cap, size_t *out_len, bool *is_key);

rd_err rd_h264_dec_create(rd_h264_dec **out);
void   rd_h264_dec_destroy(rd_h264_dec **dec);

/*
 * Decodifica um frame. Se *got_frame, nv12_out (rd_nv12_size(w, h) bytes)
 * recebeu a imagem w x h. RD_ERR_PROTOCOL: bitstream inválido ou imagem menor
 * que w x h (quem chama pede um keyframe e segue).
 */
rd_err rd_h264_dec_decode(rd_h264_dec *dec, const uint8_t *data, size_t len,
                          uint8_t *nv12_out, uint32_t w, uint32_t h, bool *got_frame);

#endif /* RD_PLATFORM_H264_H */
