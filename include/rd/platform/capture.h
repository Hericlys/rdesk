#ifndef RD_PLATFORM_CAPTURE_H
#define RD_PLATFORM_CAPTURE_H

/*
 * Captura de UMA tela (monitor) em BGRX 32 bits.
 * Windows: DXGI Desktop Duplication (GPU), com GDI como reserva.
 *
 * Posse: o buffer devolvido em *pixels pertence ao rd_capture e só é válido
 * até a próxima chamada de rd_capture_frame() ou rd_capture_destroy().
 * Uso: uma única thread por rd_capture.
 */

#include <stddef.h>
#include <stdint.h>

#include "rd/base/err.h"
#include "rd/proto/proto.h"   /* rd_monitor_info, RD_MAX_MONITORS */

typedef struct rd_capture rd_capture;

typedef struct rd_frame {
    const uint8_t *pixels;
    uint32_t width;
    uint32_t height;
    size_t stride;   /* bytes entre o início de duas linhas */
} rd_frame;

/*
 * Lista as telas ligadas: a principal primeiro, depois da esquerda para a
 * direita. Coordenadas em pixels físicos do desktop virtual (o processo é
 * DPI-aware), então podem ser negativas (tela à esquerda/acima da principal).
 */
rd_err rd_capture_list_monitors(rd_monitor_info *out, size_t max, size_t *count);

/* Começa capturando a tela principal. */
rd_err rd_capture_create(rd_capture **out);
void   rd_capture_destroy(rd_capture **cap);

/* Troca a tela capturada (vale a partir do próximo frame). */
rd_err rd_capture_select(rd_capture *cap, const rd_monitor_info *mon);

/* Captura um frame (com o cursor desenhado). Se a resolução mudou, o
 * buffer interno é recriado e os novos width/height são devolvidos.
 * RD_ERR_TIMEOUT: ainda não há o primeiro frame (tente de novo). */
rd_err rd_capture_frame(rd_capture *cap, rd_frame *out);

/* "dxgi" ou "gdi": backend usado no último frame (texto estático, para log). */
const char *rd_capture_backend(const rd_capture *cap);

#endif /* RD_PLATFORM_CAPTURE_H */
