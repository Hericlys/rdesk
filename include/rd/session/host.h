#ifndef RD_SESSION_HOST_H
#define RD_SESSION_HOST_H

/*
 * Host: escuta conexões, PEDE CONSENTIMENTO ao usuário local e, se aceito,
 * transmite a tela e aplica o input recebido. Uma sessão por vez.
 *
 * Threads: rd_host_start() cria a thread do host; os callbacks rodam NELA
 * (nunca na thread da UI). O callback de consentimento pode bloquear até o
 * usuário decidir.
 */

#include <stdbool.h>
#include <stdint.h>

#include "rd/base/err.h"

typedef enum rd_host_event {
    RD_HOST_SESSION_STARTED,
    RD_HOST_SESSION_ENDED,     /* err = motivo (RD_OK = encerramento normal) */
    RD_HOST_REJECTED           /* o usuário local recusou */
} rd_host_event;

typedef struct rd_host_callbacks {
    bool (*consent)(void *user, const char *peer);
    void (*event)(void *user, rd_host_event ev, const char *peer, rd_err err);
    void *user;
} rd_host_callbacks;

typedef struct rd_host rd_host;

/* RD_ERR_BUSY se a porta já está em uso. Posse: o chamador libera com rd_host_stop(). */
rd_err rd_host_start(uint16_t port, const rd_host_callbacks *cb, rd_host **out);

/* Encerra a sessão atual (se houver) e continua escutando. Thread-safe. */
void rd_host_end_session(rd_host *host);

/* Encerra tudo, espera a thread terminar e escreve NULL em *host. */
void rd_host_stop(rd_host **host);

#endif /* RD_SESSION_HOST_H */
