#ifndef RD_SESSION_VIEWER_H
#define RD_SESSION_VIEWER_H

/*
 * Viewer: conecta num host, recebe a tela num framebuffer e envia input.
 *
 * Threads: rd_viewer_start() cria a thread de rede (que conecta e recebe).
 * Os callbacks rodam nessa thread; a UI deve apenas repassar um aviso para a
 * própria thread (ex.: PostMessage) e desenhar usando lock/unlock_frame.
 * rd_viewer_send_* podem ser chamados de qualquer thread.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "rd/base/err.h"
#include "rd/proto/proto.h"

typedef enum rd_viewer_event {
    RD_VIEWER_CONNECTED,   /* handshake concluído */
    RD_VIEWER_RESIZED,     /* resolução do host mudou */
    RD_VIEWER_FRAME,       /* framebuffer atualizado */
    RD_VIEWER_CLOSED       /* fim; err = motivo */
} rd_viewer_event;

typedef struct rd_viewer_callbacks {
    void (*event)(void *user, rd_viewer_event ev, rd_err err);
    void *user;
} rd_viewer_callbacks;

typedef struct rd_viewer rd_viewer;

rd_err rd_viewer_start(const char *host, uint16_t port, const rd_viewer_callbacks *cb,
                       rd_viewer **out);
/* Desconecta, espera a thread de rede e libera tudo; escreve NULL em *viewer.
 * Depois do retorno, nenhum callback é chamado. */
void rd_viewer_stop(rd_viewer **viewer);

rd_err rd_viewer_send_mouse(rd_viewer *v, const rd_msg_mouse *m);
rd_err rd_viewer_send_key(rd_viewer *v, const rd_msg_key *k);

/*
 * Acesso ao framebuffer (BGRX, stride = w * 4). Se retornar true, o lock está
 * PRESO e o chamador DEVE chamar rd_viewer_unlock_frame() logo depois de
 * desenhar (seção crítica curta). Se retornar false, ainda não há imagem e
 * nada fica travado.
 */
bool rd_viewer_lock_frame(rd_viewer *v, const uint8_t **pixels, uint32_t *w, uint32_t *h);
void rd_viewer_unlock_frame(rd_viewer *v);

#endif /* RD_SESSION_VIEWER_H */
