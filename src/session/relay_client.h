#ifndef RD_SESSION_RELAY_CLIENT_H
#define RD_SESSION_RELAY_CLIENT_H

/*
 * Header PRIVADO da camada de sessão: o lado cliente do servidor de
 * encontro/retransmissão (protocolo em rd/proto/relay.h).
 *
 * Os "canos" devolvidos aqui são sockets TCP comuns: quem chama faz o TLS de
 * ponta a ponta por cima, exatamente como na rede local. Por isso o resto da
 * sessão nem sabe se a conexão é direta ou via servidor.
 */

#include <stdint.h>

#include "rd/base/err.h"
#include "rd/crypto/identity.h"
#include "rd/platform/net.h"
#include "rd/proto/relay.h"

/*
 * Viewer, em duas etapas para poder ser CANCELADO: begin conecta e envia o
 * pedido (rápido); quem chama publica o socket (para o stop conseguir dar
 * shutdown) e só então chama finish, que espera o host atender (até ~25 s).
 *
 * begin: RD_ERR_UNREACHABLE / RD_ERR_NOT_FOUND (servidor não respondeu /
 *   recusou), RD_ERR_INVALID_ARG (ID ou endereço inválido). Posse: *out.
 * finish: RD_OK = o socket virou um cano até o host. RD_ERR_OFFLINE (o ID não
 *   está online), RD_ERR_TIMEOUT (o host não atendeu), RD_ERR_BUSY (servidor
 *   lotado), RD_ERR_CLOSED/RD_ERR_PROTOCOL.
 */
rd_err rd_relay_dial_begin(const char *server, uint16_t port, const char *id, rd_socket **out);
rd_err rd_relay_dial_finish(rd_socket *s);

/* --- Plantão do host --------------------------------------------------------
 * Uma thread mantém a conexão de controle com o servidor (reconectando sozinha
 * quando cai) e, a cada pedido, abre o cano de atendimento e entrega ao host.
 * Os callbacks rodam na thread do agente. */
typedef struct rd_relay_agent_callbacks {
    /* Novo cano de um viewer. Posse de *s passa para o callback, que pode
     * guardá-lo (escrevendo NULL em *s) ou recusar (deixando como está: o
     * agente fecha). peer = endereço do viewer visto pelo servidor. */
    void (*incoming)(void *user, rd_socket **s, const char *peer);
    /* RD_OK = cadastrado e online; outro valor = sem conexão (motivo).
     * Só é chamado quando a situação MUDA. */
    void (*status)(void *user, rd_err status);
    void *user;
} rd_relay_agent_callbacks;

typedef struct rd_relay_agent rd_relay_agent;

/* `id` é emprestada e precisa viver até rd_relay_agent_stop(). */
rd_err rd_relay_agent_start(const char *server, uint16_t port, const rd_identity *id,
                            const rd_relay_agent_callbacks *cb, rd_relay_agent **out);
void rd_relay_agent_stop(rd_relay_agent **agent);

#endif /* RD_SESSION_RELAY_CLIENT_H */
