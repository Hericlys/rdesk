#ifndef RD_SESSION_VIEWER_H
#define RD_SESSION_VIEWER_H

/*
 * Viewer: conecta num host, recebe a tela num framebuffer e envia input.
 *
 * Sequência (M2): TCP -> TLS 1.3 -> callback `verify` com a impressão digital
 * do host (a UI faz o TOFU) -> HELLO -> espera o consentimento lá -> vídeo.
 *
 * Threads: rd_viewer_start() cria a thread de rede (que conecta e recebe).
 * Os callbacks rodam nessa thread; a UI deve apenas repassar um aviso para a
 * própria thread (ex.: PostMessage) e desenhar usando lock/unlock_frame.
 * `verify` pode bloquear (ex.: diálogo pedindo para conferir o ID).
 * rd_viewer_send_* podem ser chamados de qualquer thread.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "rd/base/err.h"
#include "rd/crypto/identity.h"
#include "rd/proto/proto.h"

typedef enum rd_viewer_event {
    RD_VIEWER_AUTHENTICATING,     /* senha enviada: o host está conferindo */
    /* ID confirmado, pedido enviado: esperando o "sim" lá. err = RD_ERR_DENIED
     * quando havia senha mas o acesso não supervisionado está desligado lá. */
    RD_VIEWER_AWAITING_CONSENT,
    RD_VIEWER_MONITORS,           /* lista de telas do host chegou/mudou */
    RD_VIEWER_CONNECTED,   /* handshake concluído e acesso aceito */
    RD_VIEWER_RESIZED,     /* resolução do host mudou */
    RD_VIEWER_FRAME,       /* framebuffer atualizado */
    RD_VIEWER_CLOSED       /* fim; err = motivo (RD_ERR_UNTRUSTED se verify recusou) */
} rd_viewer_event;

typedef struct rd_viewer_callbacks {
    void (*event)(void *user, rd_viewer_event ev, rd_err err);
    /* true = confia nesta chave do host e segue; false = desconecta. */
    bool (*verify)(void *user, const char *host, const uint8_t fp[RD_FP_SIZE]);
    void *user;
} rd_viewer_callbacks;

typedef struct rd_viewer rd_viewer;

/*
 * `id` é emprestado e precisa viver até rd_viewer_stop().
 * password: NULL/"" = pedir aceite ao usuário de lá; senão tenta o acesso não
 * supervisionado (é copiada; a cópia é apagada logo depois de enviada).
 * Erros de senha chegam no RD_VIEWER_CLOSED: RD_ERR_AUTH ou RD_ERR_LOCKED.
 */
rd_err rd_viewer_start(const char *host, uint16_t port, const rd_identity *id,
                       const char *password, const rd_viewer_callbacks *cb, rd_viewer **out);

/*
 * Igual, mas pela internet: conecta no servidor de encontro `relay` e pede o
 * PC `target_id` (aceita o ID como a pessoa digitou: minúsculas, sem hífen).
 * O ID do host é conferido AUTOMATICAMENTE contra a chave dele (o callback
 * `verify` não é chamado: a pessoa já disse qual ID quer). Erros extras no
 * RD_VIEWER_CLOSED: RD_ERR_OFFLINE (o PC não está online no servidor),
 * RD_ERR_TIMEOUT (não atendeu), RD_ERR_UNREACHABLE/RD_ERR_NOT_FOUND (servidor).
 */
rd_err rd_viewer_start_relay(const char *relay, uint16_t relay_port, const char *target_id,
                             const rd_identity *id, const char *password,
                             const rd_viewer_callbacks *cb, rd_viewer **out);
/* Desconecta, espera a thread de rede e libera tudo; escreve NULL em *viewer.
 * Depois do retorno, nenhum callback é chamado. */
void rd_viewer_stop(rd_viewer **viewer);

/* RD_ERR_CLOSED enquanto a sessão não foi aceita (nada vaza antes do HELLO). */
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

/* true depois que o primeiro frame H.264 chegou (para mostrar na UI/testes). */
bool rd_viewer_is_h264(const rd_viewer *v);

/* Telas do host (cópia). false enquanto a lista não chegou. */
bool rd_viewer_get_monitors(rd_viewer *v, rd_msg_monitors *out);
/* Pede ao host para transmitir a tela `index` (da lista acima). */
rd_err rd_viewer_select_monitor(rd_viewer *v, uint8_t index);

#endif /* RD_SESSION_VIEWER_H */
