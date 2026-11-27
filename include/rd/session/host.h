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
#include "rd/proto/proto.h"   /* rd_auth_status */

typedef enum rd_host_event {
    RD_HOST_SESSION_STARTED,
    RD_HOST_SESSION_STARTED_UNATTENDED,   /* entrou com a senha (sem pedido de aceite) */
    RD_HOST_SESSION_ENDED,     /* err = motivo (RD_OK = encerramento normal) */
    RD_HOST_REJECTED,          /* o usuário local recusou */
    RD_HOST_AUTH_FAILED,       /* senha errada (RD_ERR_AUTH) ou bloqueada (RD_ERR_LOCKED) */
    /* Plantão no servidor (M4): err = RD_OK online; senão o motivo de estar
     * fora. peer = endereço do servidor; peer_id = "". Vem da thread do
     * agente do servidor (não da thread do host). */
    RD_HOST_RELAY_STATUS
} rd_host_event;

/* peer = endereço IP do viewer; peer_id = ID dele (rd_fp_to_id), já
 * comprovado pelo handshake TLS. */
typedef struct rd_host_callbacks {
    bool (*consent)(void *user, const char *peer, const char *peer_id);
    void (*event)(void *user, rd_host_event ev, const char *peer, const char *peer_id, rd_err err);
    /*
     * Acesso não supervisionado (opcional; NULL = sempre desligado). Recebe a
     * senha que o viewer mandou e devolve RD_AUTH_OK, RD_AUTH_WRONG ou
     * RD_AUTH_DISABLED. O bloqueio por tentativas é feito pelo host. Pode
     * demorar (~0,5 s de PBKDF2): roda na thread do host.
     */
    rd_auth_status (*auth)(void *user, const char *password);
    void *user;
} rd_host_callbacks;

typedef struct rd_host rd_host;

/* RD_ERR_BUSY se a porta já está em uso. port = 0: não escuta na rede local
 * (só recebe conexões pelo servidor, ver rd_host_set_relay). `id` é emprestado
 * e precisa viver até rd_host_stop(). Posse: liberar com rd_host_stop(). */
rd_err rd_host_start(uint16_t port, const rd_identity *id, const rd_host_callbacks *cb,
                     rd_host **out);

/*
 * Liga (server != NULL/"") ou desliga o plantão no servidor de encontro: o PC
 * fica alcançável pelo ID, de qualquer rede. Pode ser chamado de novo para
 * trocar de servidor. Bloqueia até ~5 s ao desligar (espera a thread do
 * agente). Chamar da mesma thread que chama rd_host_stop().
 */
rd_err rd_host_set_relay(rd_host *host, const char *server, uint16_t port);

/* Encerra a sessão atual (se houver) e continua escutando. Thread-safe. */
void rd_host_end_session(rd_host *host);

/* Encerra tudo, espera a thread terminar e escreve NULL em *host. */
void rd_host_stop(rd_host **host);

#endif /* RD_SESSION_HOST_H */
