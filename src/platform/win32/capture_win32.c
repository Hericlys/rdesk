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
    rd_capture_dxgi *dxgi;    /* NULL = DXGI indisponível desde o início */
    rd_capture_gdi *gdi;      /* criado sob demanda */
    uint64_t dxgi_retry_at;
    const char *backend;      /* último backend usado (texto estático) */
};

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
    const char *force = getenv("RDESK_CAPTURE");
    if (force == NULL || strcmp(force, "gdi") != 0) {
        rd_capture_dxgi_create(&c->dxgi);   /* falhar aqui não é erro: usamos GDI */
    }
    c->backend = c->dxgi ? "dxgi" : "gdi";
    *out = c;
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
    return rd_capture_gdi_frame(c->gdi, out);
}

const char *rd_capture_backend(const rd_capture *c)
{
    return c ? c->backend : "none";
}
