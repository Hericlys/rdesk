#include "capture_internal.h"

#include <stdlib.h>
#include <string.h>

#include "rd/platform/thread.h"

enum { RD_DXGI_RETRY_MS = 1000 };

/*
 * Política: DXGI sempre que possível; GDI quando o DXGI não existe ou está
 * temporariamente indisponível (ex.: tela do UAC). Enquanto o DXGI falha,
 * tentamos recriá-lo no máximo 1x por segundo (recriar custa caro) e
 * entregamos frames do GDI no meio tempo: a imagem nunca congela.
 *
 * RDESK_CAPTURE=gdi força o GDI (útil para comparar desempenho).
 */
struct rd_capture {
    rd_monitor_info mon;      /* tela capturada agora */
    bool allow_dxgi;
    rd_capture_dxgi *dxgi;    /* NULL = DXGI indisponível para esta tela */
    rd_capture_gdi *gdi;      /* criado sob demanda */
    uint64_t dxgi_retry_at;
    const char *backend;      /* último backend usado (texto estático) */
};

/* --- Lista de telas ------------------------------------------------------ */

typedef struct rd_mon_enum {
    rd_monitor_info *out;
    size_t max, count;
} rd_mon_enum;

static BOOL CALLBACK rd_mon_cb(HMONITOR hmon, HDC dc, LPRECT rect, LPARAM lp)
{
    (void)dc;
    (void)rect;
    rd_mon_enum *e = (rd_mon_enum *)lp;
    MONITORINFO mi = { .cbSize = sizeof mi };
    if (e->count < e->max && GetMonitorInfoW(hmon, &mi)) {
        LONG w = mi.rcMonitor.right - mi.rcMonitor.left, h = mi.rcMonitor.bottom - mi.rcMonitor.top;
        if (w > 0 && h > 0 && w <= 16384 && h <= 16384) {
            e->out[e->count++] = (rd_monitor_info){
                .x = mi.rcMonitor.left, .y = mi.rcMonitor.top,
                .w = (uint16_t)w, .h = (uint16_t)h,
                .primary = (mi.dwFlags & MONITORINFOF_PRIMARY) != 0,
            };
        }
    }
    return TRUE;
}

/* Ordem estável para a UI: principal primeiro, depois da esquerda para a direita. */
static int rd_mon_cmp(const void *a, const void *b)
{
    const rd_monitor_info *ma = a, *mb = b;
    if (ma->primary != mb->primary) {
        return ma->primary ? -1 : 1;
    }
    if (ma->x != mb->x) {
        return ma->x < mb->x ? -1 : 1;
    }
    return ma->y < mb->y ? -1 : (ma->y > mb->y ? 1 : 0);
}

rd_err rd_capture_list_monitors(rd_monitor_info *out, size_t max, size_t *count)
{
    if (out == NULL || count == NULL || max == 0) {
        return RD_ERR_INVALID_ARG;
    }
    rd_mon_enum e = { out, max, 0 };
    EnumDisplayMonitors(NULL, NULL, rd_mon_cb, (LPARAM)&e);
    if (e.count == 0) {
        return RD_ERR_PLATFORM;
    }
    qsort(out, e.count, sizeof *out, rd_mon_cmp);
    *count = e.count;
    return RD_OK;
}

/* --- Captura ------------------------------------------------------------- */

rd_err rd_capture_create(rd_capture **out)
{
    if (out == NULL) {
        return RD_ERR_INVALID_ARG;
    }
    *out = NULL;
    rd_monitor_info mons[RD_MAX_MONITORS];
    size_t n = 0;
    if (rd_capture_list_monitors(mons, RD_MAX_MONITORS, &n) != RD_OK) {
        return RD_ERR_PLATFORM;
    }
    rd_capture *c = calloc(1, sizeof *c);
    if (c == NULL) {
        return RD_ERR_NO_MEMORY;
    }
    const char *force = getenv("RDESK_CAPTURE");
    c->allow_dxgi = force == NULL || strcmp(force, "gdi") != 0;
    c->mon = mons[0];   /* a principal */
    if (c->allow_dxgi) {
        rd_capture_dxgi_create(&c->mon, &c->dxgi);   /* falhar aqui não é erro: usamos GDI */
    }
    c->backend = c->dxgi ? "dxgi" : "gdi";
    *out = c;
    return RD_OK;
}

rd_err rd_capture_select(rd_capture *c, const rd_monitor_info *mon)
{
    if (c == NULL || mon == NULL || mon->w == 0 || mon->h == 0) {
        return RD_ERR_INVALID_ARG;
    }
    c->mon = *mon;
    /* A duplicação DXGI é por saída de vídeo: recria para a tela nova. */
    rd_capture_dxgi_destroy(&c->dxgi);
    if (c->allow_dxgi) {
        rd_capture_dxgi_create(&c->mon, &c->dxgi);
    }
    c->dxgi_retry_at = 0;
    return RD_OK;
}

void rd_capture_destroy(rd_capture **cap)
{
    if (cap == NULL || *cap == NULL) {
        return;
    }
    rd_capture_dxgi_destroy(&(*cap)->dxgi);
    rd_capture_gdi_destroy(&(*cap)->gdi);
    free(*cap);
    *cap = NULL;
}

rd_err rd_capture_frame(rd_capture *c, rd_frame *out)
{
    if (c == NULL || out == NULL) {
        return RD_ERR_INVALID_ARG;
    }
    if (c->dxgi != NULL && rd_time_ms() >= c->dxgi_retry_at) {
        rd_err err = rd_capture_dxgi_frame(c->dxgi, out);
        if (err == RD_OK) {
            c->backend = "dxgi";
            return err;
        }
        if (err != RD_ERR_EMPTY) {
            /* Falha de verdade: espera antes de tentar recriar (é caro). Com
             * EMPTY o DXGI está bem, só sem imagem ainda: tenta de novo já. */
            c->dxgi_retry_at = rd_time_ms() + RD_DXGI_RETRY_MS;
        }
    }
    if (c->gdi == NULL) {
        rd_err err = rd_capture_gdi_create(&c->gdi);
        if (err != RD_OK) {
            return err;
        }
    }
    c->backend = "gdi";
    return rd_capture_gdi_frame(c->gdi, &c->mon, out);
}

const char *rd_capture_backend(const rd_capture *c)
{
    return c ? c->backend : "none";
}
