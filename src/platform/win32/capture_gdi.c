#include "capture_internal.h"

#include <stdlib.h>

/*
 * Captura via GDI (BitBlt). Mais lenta que o DXGI (a CPU copia a tela toda a
 * cada frame), mas funciona em situações em que o DXGI não funciona (algumas
 * VMs, sessões RDP, monitor girado) e serve de rede de segurança.
 *
 * O processo precisa ser "DPI aware" (manifesto do rdesk.exe), senão o
 * Windows entrega a tela reduzida em monitores com escala acima de 100%.
 */

/* --- DIB compartilhado pelos dois backends ------------------------------ */

void rd_dib_free(rd_dib *d)
{
    if (d->bmp != NULL) {
        SelectObject(d->dc, d->old);
        DeleteObject(d->bmp);
    }
    if (d->dc != NULL) {
        DeleteDC(d->dc);
    }
    ZeroMemory(d, sizeof *d);
}

/* Recria o DIB só quando a resolução muda: fora do caminho quente. */
rd_err rd_dib_ensure(rd_dib *d, uint32_t w, uint32_t h)
{
    if (d->dc == NULL && (d->dc = CreateCompatibleDC(NULL)) == NULL) {
        return RD_ERR_PLATFORM;
    }
    if (d->bmp != NULL && d->w == w && d->h == h) {
        return RD_OK;
    }
    if (d->bmp != NULL) {
        SelectObject(d->dc, d->old);
        DeleteObject(d->bmp);
        d->bmp = NULL;
        d->pixels = NULL;
    }
    BITMAPINFO bi;
    ZeroMemory(&bi, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader;
    bi.bmiHeader.biWidth = (LONG)w;
    bi.bmiHeader.biHeight = -(LONG)h;   /* negativo = top-down (linha 0 em cima) */
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;

    void *bits = NULL;
    d->bmp = CreateDIBSection(d->dc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (d->bmp == NULL) {
        return RD_ERR_NO_MEMORY;
    }
    d->old = SelectObject(d->dc, d->bmp);
    d->pixels = bits;
    d->w = w;
    d->h = h;
    return RD_OK;
}

/* Nem o BitBlt nem o DXGI incluem o cursor; desenhamos por cima. */
void rd_dib_draw_cursor(rd_dib *d, int ox, int oy)
{
    CURSORINFO ci = { .cbSize = sizeof ci };
    if (!GetCursorInfo(&ci) || !(ci.flags & CURSOR_SHOWING)) {
        return;
    }
    ICONINFO ii;
    if (!GetIconInfo(ci.hCursor, &ii)) {
        return;
    }
    DrawIconEx(d->dc, ci.ptScreenPos.x - ox - (int)ii.xHotspot,
               ci.ptScreenPos.y - oy - (int)ii.yHotspot, ci.hCursor, 0, 0, 0, NULL, DI_NORMAL);
    /* GetIconInfo cria cópias dos bitmaps: somos donos e precisamos liberar. */
    if (ii.hbmMask) {
        DeleteObject(ii.hbmMask);
    }
    if (ii.hbmColor) {
        DeleteObject(ii.hbmColor);
    }
}

void rd_dib_to_frame(const rd_dib *d, rd_frame *out)
{
    GdiFlush();   /* garante que o GDI terminou de escrever no DIB antes de lermos */
    out->pixels = d->pixels;
    out->width = d->w;
    out->height = d->h;
    out->stride = (size_t)d->w * 4;
}

/* --- Backend GDI --------------------------------------------------------- */

struct rd_capture_gdi {
    HDC screen_dc;
    rd_dib dib;
};

rd_err rd_capture_gdi_create(rd_capture_gdi **out)
{
    rd_capture_gdi *c = calloc(1, sizeof *c);
    if (c == NULL) {
        return RD_ERR_NO_MEMORY;
    }
    if ((c->screen_dc = GetDC(NULL)) == NULL) {
        free(c);
        return RD_ERR_PLATFORM;
    }
    *out = c;
    return RD_OK;
}

void rd_capture_gdi_destroy(rd_capture_gdi **cap)
{
    if (cap == NULL || *cap == NULL) {
        return;
    }
    rd_capture_gdi *c = *cap;
    rd_dib_free(&c->dib);
    ReleaseDC(NULL, c->screen_dc);
    free(c);
    *cap = NULL;
}

rd_err rd_capture_gdi_frame(rd_capture_gdi *c, rd_frame *out)
{
    int w = GetSystemMetrics(SM_CXSCREEN);   /* monitor principal (multi-monitor no M6) */
    int h = GetSystemMetrics(SM_CYSCREEN);
    if (w <= 0 || h <= 0 || w > 16384 || h > 16384) {
        return RD_ERR_PLATFORM;
    }
    rd_err err = rd_dib_ensure(&c->dib, (uint32_t)w, (uint32_t)h);
    if (err != RD_OK) {
        return err;
    }
    /* CAPTUREBLT inclui janelas "layered" (menus, tooltips, sombras). */
    if (!BitBlt(c->dib.dc, 0, 0, w, h, c->screen_dc, 0, 0, SRCCOPY | CAPTUREBLT)) {
        return RD_ERR_PLATFORM;   /* ex.: tela bloqueada/área de trabalho segura */
    }
    rd_dib_draw_cursor(&c->dib, 0, 0);
    rd_dib_to_frame(&c->dib, out);
    return RD_OK;
}
