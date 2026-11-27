#include "relay_client.h"

#include <stdatomic.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "rd/base/log.h"
#include "rd/crypto/tls.h"
#include "rd/platform/thread.h"
#include "rd/trust/known_hosts.h"

enum {
    RELAY_CONNECT_TIMEOUT_MS = 5000,
    RELAY_ANSWER_TIMEOUT_MS = 25000,   /* o servidor espera o host por 20 s */
    RELAY_ACCEPT_TIMEOUT_MS = 10000,
    RELAY_TLS_HANDSHAKE_MS = 10000,
    RELAY_POLL_MS = 1000,              /* de quanto em quanto a thread confere o stop */
    RELAY_PING_MS = 30000,             /* abaixo do tempo ocioso típico de proxies (60 s) */
    RELAY_DEAD_MS = 90000,             /* nada recebido nesse tempo: conexão morta */
    RELAY_BACKOFF_MIN_MS = 2000,
    RELAY_BACKOFF_MAX_MS = 30000,
    RELAY_SERVER_MAX = 256
};

static rd_err relay_connect(const char *server, uint16_t port, rd_socket **out)
{
    rd_err err = rd_net_connect(server, port, RELAY_CONNECT_TIMEOUT_MS, out);
    return err == RD_ERR_TIMEOUT ? RD_ERR_UNREACHABLE : err;
}

/* Lê o byte de status de CONNECT/ACCEPT. A espera é por select (rd_net_wait)
 * e não por um recv bloqueante: no Windows o select acorda com certeza quando
 * o stop do viewer dá shutdown no socket; o recv bloqueante nem sempre. */
static rd_err relay_status(rd_socket *s, uint32_t timeout_ms)
{
    uint8_t st = 0xFF;
    rd_err err = rd_net_wait(s, false, timeout_ms);
    if (err == RD_OK) {
        err = rd_net_recv_all(s, &st, 1);   /* chegou algo (ou o socket caiu): não bloqueia */
    }
    if (err != RD_OK) {
        return err;
    }
    switch (st) {
    case RD_RELAY_OK:          return RD_OK;
    case RD_RELAY_OFFLINE:     return RD_ERR_OFFLINE;
    case RD_RELAY_NO_ANSWER:   return RD_ERR_TIMEOUT;
    case RD_RELAY_FULL:        return RD_ERR_BUSY;
    default:                   return RD_ERR_PROTOCOL;
    }
}

rd_err rd_relay_dial_begin(const char *server, uint16_t port, const char *id, rd_socket **out)
{
    uint8_t req[RD_RELAY_CONNECT_SIZE];
    if (server == NULL || out == NULL || rd_relay_write_connect(id, req) != RD_OK) {
        return RD_ERR_INVALID_ARG;
    }
    *out = NULL;
    rd_socket *s = NULL;
    rd_err err = relay_connect(server, port, &s);
    if (err == RD_OK && (err = rd_net_send_all(s, req, sizeof req)) != RD_OK) {
        rd_net_close(&s);
    }
    *out = s;
    return err;
}

rd_err rd_relay_dial_finish(rd_socket *s)
{
    return relay_status(s, RELAY_ANSWER_TIMEOUT_MS);
}

/* Atende um pedido: abre o cano com o token recebido pelo canal de controle. */
static rd_err relay_answer(const char *server, uint16_t port, const uint8_t token[RD_RELAY_TOKEN_SIZE],
                           rd_socket **out)
{
    uint8_t req[RD_RELAY_ACCEPT_SIZE];
    rd_relay_write_accept(token, req);
    rd_socket *s = NULL;
    rd_err err = relay_connect(server, port, &s);
    if (err == RD_OK) {
        err = rd_net_send_all(s, req, sizeof req);
    }
    if (err == RD_OK) {
        err = relay_status(s, RELAY_ACCEPT_TIMEOUT_MS);
    }
    if (err != RD_OK) {
        rd_net_close(&s);
    }
    *out = s;
    return err;
}

/* ------------------------------------------------------------------------ */
/* Agente de plantão                                                        */
/* ------------------------------------------------------------------------ */

struct rd_relay_agent {
    char server[RELAY_SERVER_MAX];
    uint16_t port;
    const rd_identity *id;
    char my_id[RD_ID_STR_SIZE];
    rd_relay_agent_callbacks cb;
    rd_thread *thread;
    atomic_bool stopping;
    rd_mutex *lock;   /* protege `cur` (só o ponteiro: o stop precisa dar shutdown) */
    rd_tls *cur;
    bool reported;    /* só a thread do agente: já avisou alguma situação? */
    rd_err last;
};

static void agent_report(rd_relay_agent *a, rd_err st)
{
    if (!a->reported || a->last != st) {
        a->reported = true;
        a->last = st;
        a->cb.status(a->cb.user, st);
    }
}

/* Publica (ou retira) a conexão atual. true = o agente está parando. */
static bool agent_publish(rd_relay_agent *a, rd_tls *t)
{
    rd_mutex_lock(a->lock);
    a->cur = t;
    bool stopping = atomic_load(&a->stopping);
    rd_mutex_unlock(a->lock);
    return stopping;
}

static rd_err agent_send(rd_tls *t, rd_relay_msg type)
{
    uint8_t msg[RD_RELAY_CTRL_HEADER];
    size_t n = 0;
    rd_err err = rd_relay_write_ctrl(type, NULL, 0, msg, sizeof msg, &n);
    return err == RD_OK ? rd_tls_send_all(t, msg, n) : err;
}

/*
 * Lê o RESTO de uma mensagem cujo 1º byte (tipo) já chegou. A espera "ociosa"
 * é feita sobre um único byte de propósito: um recv com prazo pode estourar
 * no meio de uma leitura maior e perder bytes já consumidos, dessincronizando
 * o fluxo. Com 1 byte, ou ele chegou inteiro ou não chegou nada.
 */
static rd_err agent_read_rest(rd_tls *t, uint8_t type, uint8_t *body, size_t *len)
{
    uint8_t hdr[RD_RELAY_CTRL_HEADER];
    hdr[0] = type;
    rd_err err = rd_tls_recv_all(t, hdr + 1, 2, RELAY_ACCEPT_TIMEOUT_MS);
    uint8_t ty = 0;
    if (err == RD_OK) {
        err = rd_relay_read_ctrl_header(hdr, &ty, len);
    }
    if (err == RD_OK && *len > 0) {
        err = rd_tls_recv_all(t, body, *len, RELAY_ACCEPT_TIMEOUT_MS);
    }
    return err;
}

static void agent_incoming(rd_relay_agent *a, const uint8_t *body, size_t len)
{
    uint8_t token[RD_RELAY_TOKEN_SIZE];
    char peer[RD_RELAY_ADDR_MAX];
    if (rd_relay_unpack_incoming(body, len, token, peer) != RD_OK) {
        return;
    }
    rd_socket *s = NULL;
    rd_err err = relay_answer(a->server, a->port, token, &s);
    if (err != RD_OK) {
        rd_log_write(RD_LOG_WARN, "relay", "could not answer %s: %s", peer, rd_err_str(err));
        return;
    }
    a->cb.incoming(a->cb.user, &s, peer);
    rd_net_close(&s);   /* NULL se o host ficou com ele */
}

/* Uma conexão de controle do começo ao fim. *registered = chegou a ficar online. */
static rd_err agent_session(rd_relay_agent *a, bool *registered)
{
    *registered = false;
    rd_socket *s = NULL;
    rd_err err = relay_connect(a->server, a->port, &s);
    if (err != RD_OK) {
        return err;
    }
    uint8_t pre[RD_RELAY_PREAMBLE_SIZE];
    rd_relay_write_preamble(RD_RELAY_KIND_CONTROL, pre);
    if ((err = rd_net_send_all(s, pre, sizeof pre)) != RD_OK) {
        rd_net_close(&s);
        return err;
    }
    rd_tls *t = NULL;
    if ((err = rd_tls_create(&s, a->id, RD_TLS_CLIENT, &t)) != RD_OK) {   /* s vira do TLS */
        return err;
    }
    if (agent_publish(a, t)) {
        agent_publish(a, NULL);
        rd_tls_close(&t);
        return RD_OK;
    }

    /* O servidor tem a chave dele, mas não a conferimos (ainda): ele não
     * enxerga as sessões (TLS de ponta a ponta por dentro) e não consegue se
     * passar por outro PC (o viewer confere a chave do host). O pior que um
     * servidor falso faz é não entregar conexões. */
    err = rd_tls_handshake(t, RELAY_TLS_HANDSHAKE_MS);
    uint8_t body[RD_RELAY_CTRL_MAX];
    size_t len = 0;
    uint8_t type = 0;
    if (err == RD_OK) {
        err = rd_tls_recv_all(t, &type, 1, RELAY_ACCEPT_TIMEOUT_MS);
    }
    if (err == RD_OK) {
        err = agent_read_rest(t, type, body, &len);
    }
    if (err == RD_OK) {
        char id[RD_ID_STR_SIZE], addr[RD_RELAY_ADDR_MAX];
        if (type != RD_RELAY_MSG_REGISTERED || rd_relay_unpack_registered(body, len, id, addr) != RD_OK ||
            strcmp(id, a->my_id) != 0) {
            err = RD_ERR_PROTOCOL;
        } else {
            *registered = true;
            rd_log_write(RD_LOG_INFO, "relay", "online at %s:%u as %s (public address %s)", a->server,
                         (unsigned)a->port, id, addr);
            agent_report(a, RD_OK);
        }
    }

    uint64_t last_rx = rd_time_ms(), last_ping = last_rx;
    while (err == RD_OK && !atomic_load(&a->stopping)) {
        err = rd_tls_recv_all(t, &type, 1, RELAY_POLL_MS);
        uint64_t now = rd_time_ms();
        if (err == RD_ERR_TIMEOUT) {
            err = RD_OK;
            if (now - last_rx >= RELAY_DEAD_MS) {
                err = RD_ERR_TIMEOUT;   /* nem o PONG voltou: a conexão morreu sem avisar */
            } else if (now - last_ping >= RELAY_PING_MS) {
                last_ping = now;
                err = agent_send(t, RD_RELAY_MSG_PING);
            }
            continue;
        }
        if (err != RD_OK || (err = agent_read_rest(t, type, body, &len)) != RD_OK) {
            break;
        }
        last_rx = now;
        if (type == RD_RELAY_MSG_INCOMING) {
            agent_incoming(a, body, len);
        }
        /* PONG e tipos desconhecidos: só contam como "sinal de vida". */
    }
    agent_publish(a, NULL);
    rd_tls_close(&t);
    return err;
}

static int agent_thread(void *arg)
{
    rd_relay_agent *a = arg;
    uint32_t backoff = RELAY_BACKOFF_MIN_MS;
    while (!atomic_load(&a->stopping)) {
        bool registered = false;
        rd_err err = agent_session(a, &registered);
        if (atomic_load(&a->stopping)) {
            break;
        }
        agent_report(a, err == RD_OK ? RD_ERR_CLOSED : err);
        rd_log_write(RD_LOG_INFO, "relay", "disconnected from %s: %s (retrying in %u s)", a->server,
                     rd_err_str(err), (unsigned)(backoff / 1000));
        /* Espera crescente entre tentativas (2, 4, 8... até 30 s): servidor fora
         * do ar não vira uma enxurrada de conexões de todos os clientes. */
        if (registered) {
            backoff = RELAY_BACKOFF_MIN_MS;
        }
        for (uint32_t waited = 0; waited < backoff && !atomic_load(&a->stopping); waited += 200) {
            rd_sleep_ms(200);
        }
        backoff = backoff * 2 > RELAY_BACKOFF_MAX_MS ? RELAY_BACKOFF_MAX_MS : backoff * 2;
    }
    return 0;
}

rd_err rd_relay_agent_start(const char *server, uint16_t port, const rd_identity *id,
                            const rd_relay_agent_callbacks *cb, rd_relay_agent **out)
{
    if (server == NULL || server[0] == '\0' || strlen(server) >= RELAY_SERVER_MAX || id == NULL ||
        cb == NULL || cb->incoming == NULL || cb->status == NULL || out == NULL) {
        return RD_ERR_INVALID_ARG;
    }
    *out = NULL;
    rd_relay_agent *a = calloc(1, sizeof *a);
    if (a == NULL) {
        return RD_ERR_NO_MEMORY;
    }
    memcpy(a->server, server, strlen(server) + 1);
    a->port = port;
    a->id = id;
    a->cb = *cb;
    uint8_t fp[RD_FP_SIZE];
    rd_identity_fingerprint(id, fp);
    rd_fp_to_id(fp, a->my_id);
    atomic_init(&a->stopping, false);
    rd_err err = rd_mutex_create(&a->lock);
    if (err == RD_OK) {
        err = rd_thread_create(agent_thread, a, &a->thread);
    }
    if (err != RD_OK) {
        rd_mutex_destroy(&a->lock);
        free(a);
        return err;
    }
    *out = a;
    return RD_OK;
}

void rd_relay_agent_stop(rd_relay_agent **agent)
{
    if (agent == NULL || *agent == NULL) {
        return;
    }
    rd_relay_agent *a = *agent;
    atomic_store(&a->stopping, true);
    rd_mutex_lock(a->lock);
    if (a->cur != NULL) {
        rd_tls_shutdown(a->cur);   /* não bloqueia nem pega outro lock */
    }
    rd_mutex_unlock(a->lock);
    /* Pode levar até ~5 s se estiver no meio de um connect ao servidor. */
    rd_thread_join(&a->thread, NULL);
    rd_mutex_destroy(&a->lock);
    free(a);
    *agent = NULL;
}
