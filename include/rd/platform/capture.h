#ifndef RD_PLATFORM_CAPTURE_H
#define RD_PLATFORM_CAPTURE_H

/*
 * Captura da tela principal em BGRX 32 bits.
 * Windows: DXGI Desktop Duplication (GPU), com GDI como reserva.
 *
 * Posse: o buffer devolvido em *pixels pertence ao rd_capture e só é válido
 * até a próxima chamada de rd_capture_frame() ou rd_capture_destroy().
 * Uso: uma única thread por rd_capture.
 */

#include <stddef.h>
#include <stdint.h>

#include "rd/base/err.h"

typedef struct rd_capture rd_capture;

typedef struct rd_frame {
    const uint8_t *pixels;
    uint32_t width;
    uint32_t height;
    size_t stride;   /* bytes entre o início de duas linhas */
} rd_frame;

rd_err rd_capture_create(rd_capture **out);
void   rd_capture_destroy(rd_capture **cap);
/* Captura um frame (com o cursor desenhado). Se a resolução mudou, o
 * buffer interno é recriado e os novos width/height são devolvidos.
 * RD_ERR_TIMEOUT: ainda não há o primeiro frame (tente de novo). */
rd_err rd_capture_frame(rd_capture *cap, rd_frame *out);

/* "dxgi" ou "gdi": backend usado no último frame (texto estático, para log). */
const char *rd_capture_backend(const rd_capture *cap);

#endif /* RD_PLATFORM_CAPTURE_H */
