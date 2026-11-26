#include "rd/platform/capture.h"

#include <stdlib.h>
#include <windows.h>

/*
 * Captura via GDI (BitBlt). É a forma mais simples e compatível; no M3 trocamos
 * por DXGI Desktop Duplication (GPU, recebe só as regiões alteradas).
 *
 * O processo precisa ser "DPI aware" (manifesto do rdesk.exe), senão o
 * Windows entrega a tela reduzida em monitores com escala acima de 100%.
 */
struct rd_capture {
    HDC screen_dc;
    HDC mem_dc;
    HBITMAP bitmap;
    HGDIOBJ old_bitmap;
    uint8_t *pixels;      /* memória do DIB: pertence ao bitmap */
    uint32_t width;
    uint32_t height;
};

static void rd_capture_release_bitmap(rd_capture *c)
{
    if (c->bitmap != NULL) {
        SelectObject(c->mem_dc, c->old_bitmap);
        DeleteObject(c->bitmap);
        c->bitmap = NULL;
        c->pixels = NULL;
    }
}

/* Recria o DIB só quando a resolução muda: fora do caminho quente. */
static rd_err rd_capture_ensure_bitmap(rd_capture *c, uint32_t w, uint32_t h)
{
    if (c->bitmap != NULL && c->width == w && c->height == h) {
        return RD_OK;
    }
    rd_capture_release_bitmap(c);

    BITMAPINFO bi;
    ZeroMemory(&bi, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader;
    bi.bmiHeader.biWidth = (LONG)w;
    bi.bmiHeader.biHeight = -(LONG)h;   /* negativo = top-down (linha 0 em cima) */
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;

    void *bits = NULL;
    c->bitmap = CreateDIBSection(c->mem_dc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (c->bitmap == NULL) {
        return RD_ERR_NO_MEMORY;
    }
    c->old_bitmap = SelectObject(c->mem_dc, c->bitmap);
    c->pixels = bits;
    c->width = w;
    c->height = h;
    return RD_OK;
}

rd_err rd_capture_create(rd_capture **out)
{
    if (out == NULL) {
        return RD_ERR_INVALID_ARG;
    }
    *out = NULL;
    rd_capture *c = calloc(1, sizeof *c);
    if (c == NULL) {
        return RD_ERR_NO_MEMORY;
    }
    c->screen_dc = GetDC(NULL);
    c->mem_dc = c->screen_dc ? CreateCompatibleDC(c->screen_dc) : NULL;
    if (c->mem_dc == NULL) {
        if (c->screen_dc) {
            ReleaseDC(NULL, c->screen_dc);
        }
        free(c);
        return RD_ERR_PLATFORM;
    }
    *out = c;
    return RD_OK;
}

void rd_capture_destroy(rd_capture **cap)
{
    if (cap == NULL || *cap == NULL) {
        return;
    }
    rd_capture *c = *cap;
    rd_capture_release_bitmap(c);
    DeleteDC(c->mem_dc);
    ReleaseDC(NULL, c->screen_dc);
    free(c);
    *cap = NULL;
}

/* O BitBlt não inclui o cursor; desenhamos por cima para o viewer vê-lo. */
static void rd_capture_draw_cursor(rd_capture *c)
{
    CURSORINFO ci = { .cbSize = sizeof ci };
    if (!GetCursorInfo(&ci) || !(ci.flags & CURSOR_SHOWING)) {
        return;
    }
    ICONINFO ii;
    if (!GetIconInfo(ci.hCursor, &ii)) {
        return;
    }
    DrawIconEx(c->mem_dc, ci.ptScreenPos.x - (int)ii.xHotspot, ci.ptScreenPos.y - (int)ii.yHotspot,
               ci.hCursor, 0, 0, 0, NULL, DI_NORMAL);
    /* GetIconInfo cria cópias dos bitmaps: somos donos e precisamos liberar. */
    if (ii.hbmMask) {
        DeleteObject(ii.hbmMask);
    }
    if (ii.hbmColor) {
        DeleteObject(ii.hbmColor);
    }
}

rd_err rd_capture_frame(rd_capture *c, rd_frame *out)
{
    if (c == NULL || out == NULL) {
        return RD_ERR_INVALID_ARG;
    }
    int w = GetSystemMetrics(SM_CXSCREEN);   /* monitor principal (multi-monitor no M6) */
    int h = GetSystemMetrics(SM_CYSCREEN);
    if (w <= 0 || h <= 0 || w > 16384 || h > 16384) {
        return RD_ERR_PLATFORM;
    }
    rd_err err = rd_capture_ensure_bitmap(c, (uint32_t)w, (uint32_t)h);
    if (err != RD_OK) {
        return err;
    }
    /* CAPTUREBLT inclui janelas "layered" (menus, tooltips, sombras). */
    if (!BitBlt(c->mem_dc, 0, 0, w, h, c->screen_dc, 0, 0, SRCCOPY | CAPTUREBLT)) {
        return RD_ERR_PLATFORM;   /* ex.: tela bloqueada/área de trabalho segura */
    }
    rd_capture_draw_cursor(c);
    GdiFlush();   /* garante que o GDI terminou de escrever no DIB antes de lermos */

    out->pixels = c->pixels;
    out->width = c->width;
    out->height = c->height;
    out->stride = (size_t)c->width * 4;
    return RD_OK;
}
