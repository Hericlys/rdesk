#ifndef RD_SESSION_HOST_H
#define RD_SESSION_HOST_H

/*
 * Host: escuta conexões, PEDE CONSENTIMENTO ao usuário local e, se aceito,
 * transmite a tela e aplica o input recebido. Uma sessão por vez.
 *
 * Sequência de uma conexão (M2):
 *   1. TCP aceito -> handshake TLS 1.3 com autenticação mútua (10 s);
 *   2. espera o HELLO do viewer (o usuário de lá pode estar conferindo o
 *      nosso ID antes de seguir);
 *   3. pergunta ao usuário local, mostrando o ID verificado do viewer;
 *   4. só então responde o HELLO e começa a enviar a tela.
 * Nenhum pixel ou input passa antes do "sim" do passo 3.
 *
 * Threads: rd_host_start() cria a thread do host; os callbacks rodam NELA
 * (nunca na thread da UI). O callback de consentimento pode bloquear até o
 * usuário decidir.
 */

#include <stdbool.h>
#include <stdint.h>

#include "rd/base/err.h"
#include "rd/crypto/identity.h"

typedef enum rd_host_event {
    RD_HOST_SESSION_STARTED,
    RD_HOST_SESSION_ENDED,     /* err = motivo (RD_OK = encerramento normal) */
    RD_HOST_REJECTED           /* o usuário local recusou */
} rd_host_event;

/* peer = endereço IP do viewer; peer_id = ID dele (rd_fp_to_id), já
 * comprovado pelo handshake TLS. */
typedef struct rd_host_callbacks {
    bool (*consent)(void *user, const char *peer, const char *peer_id);
    void (*event)(void *user, rd_host_event ev, const char *peer, const char *peer_id, rd_err err);
    void *user;
} rd_host_callbacks;

typedef struct rd_host rd_host;

/* RD_ERR_BUSY se a porta já está em uso. `id` é emprestado e precisa viver até
 * rd_host_stop(). Posse: o chamador libera o host com rd_host_stop(). */
rd_err rd_host_start(uint16_t port, const rd_identity *id, const rd_host_callbacks *cb,
                     rd_host **out);

/* Encerra a sessão atual (se houver) e continua escutando. Thread-safe. */
void rd_host_end_session(rd_host *host);

/* Encerra tudo, espera a thread terminar e escreve NULL em *host. */
void rd_host_stop(rd_host **host);

#endif /* RD_SESSION_HOST_H */
