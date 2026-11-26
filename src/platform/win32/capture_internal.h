#ifndef RD_PLATFORM_WIN32_CAPTURE_INTERNAL_H
#define RD_PLATFORM_WIN32_CAPTURE_INTERNAL_H

/*
 * Header PRIVADO dos backends de captura no Windows.
 *
 *   capture_win32.c  rd_capture público: escolhe DXGI e cai para GDI
 *   capture_dxgi.c   DXGI Desktop Duplication (GPU; preferido)
 *   capture_gdi.c    BitBlt (compatível; usado quando o DXGI falha)
 *
 * Os dois backends entregam o frame num DIB (bitmap do GDI com memória
 * acessível): assim o cursor é desenhado com DrawIconEx, do mesmo jeito,
 * nos dois casos.
 */

#include <stdint.h>
#include <windows.h>

#include "rd/base/err.h"
#include "rd/platform/capture.h"

typedef struct rd_dib {
    HDC dc;
    HBITMAP bmp;
    HGDIOBJ old;
    uint8_t *pixels;   /* memória do DIB: pertence ao bitmap */
    uint32_t w, h;
} rd_dib;

/* Cria o DC na primeira chamada; recria o bitmap só se o tamanho mudar. */
rd_err rd_dib_ensure(rd_dib *d, uint32_t w, uint32_t h);
void   rd_dib_free(rd_dib *d);
/* Desenha o cursor atual; (ox, oy) = canto da tela capturada no desktop virtual. */
void   rd_dib_draw_cursor(rd_dib *d, int ox, int oy);
void   rd_dib_to_frame(const rd_dib *d, rd_frame *out);

typedef struct rd_capture_gdi rd_capture_gdi;
rd_err rd_capture_gdi_create(rd_capture_gdi **out);
void   rd_capture_gdi_destroy(rd_capture_gdi **c);
/* Captura o retângulo da tela `mon` no desktop virtual. */
rd_err rd_capture_gdi_frame(rd_capture_gdi *c, const rd_monitor_info *mon, rd_frame *out);

typedef struct rd_capture_dxgi rd_capture_dxgi;
/* Duplica a saída (monitor) cujo canto superior esquerdo é (mon->x, mon->y). */
rd_err rd_capture_dxgi_create(const rd_monitor_info *mon, rd_capture_dxgi **out);
void   rd_capture_dxgi_destroy(rd_capture_dxgi **c);
/* RD_ERR_PLATFORM: duplicação perdida (troca de resolução, tela do UAC...);
 * a próxima chamada tenta recriar. RD_ERR_EMPTY: duplicação ok, mas ainda sem
 * imagem confiável (nenhuma mudança desde a criação): use o GDI neste frame. */
rd_err rd_capture_dxgi_frame(rd_capture_dxgi *c, rd_frame *out);

#endif /* RD_PLATFORM_WIN32_CAPTURE_INTERNAL_H */
