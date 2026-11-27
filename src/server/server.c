#include "rd/server/server.h"

#include <stdatomic.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "rd/base/log.h"
#include "rd/crypto/crypto.h"
#include "rd/crypto/tls.h"
#include "rd/platform/net.h"
#include "rd/platform/thread.h"
#include "rd/proto/relay.h"

enum {
    SRV_MAX_CONNS = 1024,           /* teto de conexões simultâneas (protege memória/threads) */
    SRV_ACCEPT_POLL_MS = 250,
    SRV_PREAMBLE_TIMEOUT_MS = 10000,  /* quem conecta e não fala nada é derrubado */
    SRV_TLS_HANDSHAKE_MS = 10000,
    SRV_CTRL_IDLE_MS = 90000,       /* o host manda PING a cada 30 s; 3 perdidos = caiu */
    SRV_ANSWER_TIMEOUT_MS = 20000,  /* tempo para o host atender um pedido */
    SRV_WAIT_SLICE_MS = 250,
    SRV_RELAY_BUF = 64 * 1024
};

/* Slots de sockets "vigiados": o stop precisa conseguir destravar qualquer
 * thread bloqueada num recv. Uma conexão de viewer chega a ter dois sockets
 * (o dela e o do host, recebido do ACCEPT). */
enum { WATCH_OWN = 0, WATCH_PEER = 1, WATCH_SLOTS = 2 };

typedef struct srv_conn {
    struct rd_server *srv;
    rd_thread *thread;
    rd_socket *sock;                 /* posse desta conexão (pode ser transferido no ACCEPT) */
    rd_socket *watch[WATCH_SLOTS];   /* protegido por srv->conns_lock */
    char peer[RD_NET_ADDR_MAX];
    atomic_bool done;
    struct srv_conn *next;
} srv_conn;

/*
 * Host de plantão. Contado por referência: a thread dele (1 ref) e qualquer
 * thread de viewer que esteja enviando um INCOMING (1 ref cada). Quem soltar a
 * última fecha o TLS. Sem isso, o host poderia cair no meio do envio e o viewer
 * usaria memória já liberada.
 */
typedef struct srv_ctrl {
    atomic_int refs;
    char id[RD_ID_STR_SIZE];
    rd_tls *tls;
    struct srv_ctrl *next;   /* lista do registro (protegida por reg_lock) */
} srv_ctrl;

/* Pedido de viewer esperando o host atender. Vive na STACK da thread do
 * viewer; a lista (pend_lock) só guarda o ponteiro enquanto ele espera. */
typedef enum pend_state { PEND_WAITING, PEND_CLAIMED, PEND_DELIVERED } pend_state;

typedef struct srv_pending {
    uint8_t token[RD_RELAY_TOKEN_SIZE];
    pend_state state;
    rd_socket *host_sock;   /* entregue pelo ACCEPT (NULL = falhou) */
    rd_event *ready;
    struct srv_pending *next;
} srv_pending;

struct rd_server {
    const rd_identity *id;
    rd_socket *listener;
    rd_thread *thread;
    atomic_bool stopping;
    atomic_size_t relays;

    /* Três locks independentes, NUNCA segurados ao mesmo tempo (regra do
     * projeto: sem locks aninhados, sem risco de deadlock por ordem). */
    rd_mutex *conns_lock;     /* lista de conexões + sockets vigiados */
    srv_conn *conns;
    size_t nconns;
    rd_mutex *reg_lock;       /* registro de hosts de plantão */
    srv_ctrl *ctrls;
    rd_mutex *pend_lock;      /* pedidos esperando atendimento */
    srv_pending *pending;
};

/* ------------------------------------------------------------------------ */
/* Sockets vigiados                                                         */
/* ------------------------------------------------------------------------ */

static void conn_watch(srv_conn *c, int slot, rd_socket *s)
{
    rd_mutex_lock(c->srv->conns_lock);
    c->watch[slot] = s;
    rd_mutex_unlock(c->srv->conns_lock);
}

/* Fecha um socket desta conexão: tira da vigilância ANTES de liberar, assim o
 * stop nunca chama shutdown num socket já liberado. */
static void conn_close(srv_conn *c, int slot, rd_socket **s)
{
    conn_watch(c, slot, NULL);
    rd_net_close(s);
}

/* ------------------------------------------------------------------------ */
/* Registro de hosts                                                        */
/* ------------------------------------------------------------------------ */

static void ctrl_release(srv_ctrl *k)
{
    if (atomic_fetch_sub(&k->refs, 1) == 1) {
        rd_tls_close(&k->tls);
        free(k);
    }
}

/* Cadastra; se o mesmo ID já estava de plantão (ex.: o PC trocou de rede e
 * reconectou antes da conexão velha cair), a nova substitui a antiga. */
static void reg_add(rd_server *srv, srv_ctrl *k)
{
    rd_mutex_lock(srv->reg_lock);
    for (srv_ctrl **pp = &srv->ctrls; *pp != NULL; pp = &(*pp)->next) {
        if (strcmp((*pp)->id, k->id) == 0) {
            srv_ctrl *old = *pp;
            *pp = old->next;
            rd_tls_shutdown(old->tls);   /* a thread antiga acorda e encerra sozinha */
            break;
        }
    }
    k->next = srv->ctrls;
    srv->ctrls = k;
    rd_mutex_unlock(srv->reg_lock);
}

static void reg_remove(rd_server *srv, srv_ctrl *k)
{
    rd_mutex_lock(srv->reg_lock);
    for (srv_ctrl **pp = &srv->ctrls; *pp != NULL; pp = &(*pp)->next) {
        if (*pp == k) {   /* compara o ponteiro: pode já ter sido substituído */
            *pp = k->next;
            break;
        }
    }
    rd_mutex_unlock(srv->reg_lock);
}

/* Procura um host pelo ID e devolve com uma referência a mais (ou NULL). */
static srv_ctrl *reg_find(rd_server *srv, const char *id)
{
    rd_mutex_lock(srv->reg_lock);
    srv_ctrl *k = srv->ctrls;
    while (k != NULL && strcmp(k->id, id) != 0) {
        k = k->next;
    }
    if (k != NULL) {
        atomic_fetch_add(&k->refs, 1);
    }
    rd_mutex_unlock(srv->reg_lock);
    return k;
}

static rd_err ctrl_send(rd_tls *t, rd_relay_msg type, const uint8_t *payload, size_t len)
{
    uint8_t msg[RD_RELAY_CTRL_HEADER + RD_RELAY_CTRL_MAX];
    size_t n = 0;
    rd_err err = rd_relay_write_ctrl(type, payload, len, msg, sizeof msg, &n);
    return err == RD_OK ? rd_tls_send_all(t, msg, n) : err;
}

/* ------------------------------------------------------------------------ */
/* CONTROL: host de plantão                                                 */
/* ------------------------------------------------------------------------ */

static void handle_control(srv_conn *c)
{
    rd_server *srv = c->srv;
    rd_socket *raw = c->sock;
    rd_net_set_recv_timeout(raw, 0);
    srv_ctrl *k = calloc(1, sizeof *k);
    if (k == NULL) {
        conn_close(c, WATCH_OWN, &c->sock);
        return;
    }
    atomic_init(&k->refs, 1);
    /* rd_tls_create assume o socket SEMPRE (e o libera se falhar): tira da
     * vigilância antes, e devolve depois do sucesso (o ponteiro cru continua
     * válido enquanto o TLS existir). */
    conn_watch(c, WATCH_OWN, NULL);
    if (rd_tls_create(&c->sock, srv->id, RD_TLS_SERVER, &k->tls) != RD_OK) {
        free(k);
        return;
    }
    conn_watch(c, WATCH_OWN, raw);
    /* O stop pode ter passado pela lista justo na janela acima: confere depois
     * de voltar à vigilância (ou ele nos vê, ou nós o vemos). */
    rd_err err = atomic_load(&srv->stopping) ? RD_ERR_CLOSED : rd_tls_handshake(k->tls, SRV_TLS_HANDSHAKE_MS);
    if (err == RD_OK) {
        /* O ID vem da CHAVE comprovada no handshake, nunca de algo que o
         * cliente diz: ninguém se cadastra com o ID de outro PC. */
        uint8_t fp[RD_FP_SIZE];
        rd_tls_peer_fingerprint(k->tls, fp);
        rd_fp_to_id(fp, k->id);
        reg_add(srv, k);
        rd_log_write(RD_LOG_INFO, "server", "online: %s (%s)", k->id, c->peer);

        uint8_t payload[RD_RELAY_CTRL_MAX];
        size_t plen = 0;
        err = rd_relay_pack_registered(k->id, c->peer, payload, sizeof payload, &plen);
        if (err == RD_OK) {
            err = ctrl_send(k->tls, RD_RELAY_MSG_REGISTERED, payload, plen);
        }
        while (err == RD_OK && !atomic_load(&srv->stopping)) {
            uint8_t hdr[RD_RELAY_CTRL_HEADER], body[RD_RELAY_CTRL_MAX];
            uint8_t type = 0;
            size_t len = 0;
            if ((err = rd_tls_recv_all(k->tls, hdr, sizeof hdr, SRV_CTRL_IDLE_MS)) != RD_OK ||
                (err = rd_relay_read_ctrl_header(hdr, &type, &len)) != RD_OK ||
                (len > 0 && (err = rd_tls_recv_all(k->tls, body, len, SRV_CTRL_IDLE_MS)) != RD_OK)) {
                break;
            }
            if (type == RD_RELAY_MSG_PING) {
                err = ctrl_send(k->tls, RD_RELAY_MSG_PONG, NULL, 0);
            }
            /* Outros tipos: ignorados (versões futuras do cliente). */
        }
        reg_remove(srv, k);
        rd_log_write(RD_LOG_INFO, "server", "offline: %s (%s)", k->id, rd_err_str(err));
    }
    rd_tls_shutdown(k->tls);
    conn_watch(c, WATCH_OWN, NULL);   /* o socket será liberado junto com o TLS */
    ctrl_release(k);
}

/* ------------------------------------------------------------------------ */
/* Retransmissão                                                            */
/* ------------------------------------------------------------------------ */

typedef struct pump {
    rd_socket *from, *to;
    uint8_t *buf;
    atomic_bool *dead;          /* compartilhado pelos dois sentidos */
    const atomic_bool *stopping;
} pump;

static bool pump_should_stop(const pump *p)
{
    return atomic_load(p->dead) || atomic_load(p->stopping);
}

/* Envia tudo num socket NÃO bloqueante, esperando em fatias curtas. */
static bool pump_send(const pump *p, const uint8_t *buf, size_t len)
{
    while (len > 0) {
        size_t sent = 0;
        rd_err err = rd_net_send_some(p->to, buf, len, &sent);
        if (err == RD_ERR_WOULD_BLOCK) {
            /* O outro lado não está lendo rápido: espera, mas sem ficar surdo
             * ao pedido de parada. */
            if (pump_should_stop(p)) {
                return false;
            }
            rd_net_wait(p->to, true, SRV_WAIT_SLICE_MS);
            continue;
        }
        if (err != RD_OK) {
            return false;
        }
        buf += sent;
        len -= sent;
    }
    return true;
}

/*
 * Copia bytes de um lado para o outro até alguém fechar ou o servidor parar.
 * Por que sockets não bloqueantes + espera em fatias? No Windows, um recv
 * BLOQUEANTE nem sempre acorda quando outra thread dá shutdown no socket:
 * o stop do servidor podia ficar preso para sempre. A espera com select
 * (rd_net_wait) acorda com certeza, e a cada fatia conferimos as flags.
 */
static int pump_run(void *arg)
{
    pump *p = arg;
    while (!pump_should_stop(p)) {
        if (rd_net_wait(p->from, false, SRV_WAIT_SLICE_MS) == RD_ERR_TIMEOUT) {
            continue;
        }
        size_t got = 0;
        rd_err err = rd_net_recv_some(p->from, p->buf, SRV_RELAY_BUF, &got);
        if (err == RD_ERR_WOULD_BLOCK) {
            continue;
        }
        if (err != RD_OK || !pump_send(p, p->buf, got)) {
            break;
        }
    }
    /* Derruba OS DOIS sentidos: uma sessão pela metade não serve para nada. */
    atomic_store(p->dead, true);
    rd_net_shutdown(p->from);
    rd_net_shutdown(p->to);
    return 0;
}

static void relay_run(rd_server *srv, rd_socket *viewer, rd_socket *host)
{
    /* Buffers alocados UMA vez por sessão (nada de malloc no laço de cópia). */
    uint8_t *bufs = malloc(2 * (size_t)SRV_RELAY_BUF);
    if (bufs == NULL || rd_net_set_nonblocking(viewer, true) != RD_OK ||
        rd_net_set_nonblocking(host, true) != RD_OK) {
        free(bufs);
        return;
    }
    atomic_bool dead;
    atomic_init(&dead, false);
    pump up = { viewer, host, bufs, &dead, &srv->stopping };
    pump down = { host, viewer, bufs + SRV_RELAY_BUF, &dead, &srv->stopping };
    rd_thread *t = NULL;
    atomic_fetch_add(&srv->relays, 1);
    if (rd_thread_create(pump_run, &down, &t) == RD_OK) {
        pump_run(&up);   /* um sentido nesta thread, o outro na auxiliar */
        rd_thread_join(&t, NULL);
    }
    atomic_fetch_sub(&srv->relays, 1);
    free(bufs);
}

/* ------------------------------------------------------------------------ */
/* CONNECT: viewer pedindo um host                                          */
/* ------------------------------------------------------------------------ */

static void pend_add(rd_server *srv, srv_pending *p)
{
    rd_mutex_lock(srv->pend_lock);
    p->next = srv->pending;
    srv->pending = p;
    rd_mutex_unlock(srv->pend_lock);
}

static void pend_unlink_locked(rd_server *srv, srv_pending *p)
{
    for (srv_pending **pp = &srv->pending; *pp != NULL; pp = &(*pp)->next) {
        if (*pp == p) {
            *pp = p->next;
            return;
        }
    }
}

/*
 * Lê um pedido curto (preâmbulo, ID, token). Espera os dados com select em
 * fatias (acorda no stop, ver pump_run) e só então lê; o SO_RCVTIMEO de 10 s
 * fica de rede de segurança se só metade do pedido chegar.
 */
static rd_err recv_request(rd_server *srv, rd_socket *s, void *buf, size_t len)
{
    uint64_t deadline = rd_time_ms() + SRV_PREAMBLE_TIMEOUT_MS;
    for (;;) {
        if (atomic_load(&srv->stopping)) {
            return RD_ERR_CLOSED;
        }
        rd_err err = rd_net_wait(s, false, SRV_WAIT_SLICE_MS);
        if (err == RD_OK) {
            return rd_net_recv_all(s, buf, len);
        }
        if (err != RD_ERR_TIMEOUT || rd_time_ms() >= deadline) {
            return RD_ERR_TIMEOUT;
        }
    }
}

static void send_status(rd_socket *s, rd_relay_status st)
{
    uint8_t b = (uint8_t)st;
    rd_net_send_all(s, &b, 1);   /* melhor esforço: em erro a conexão fecha de qualquer jeito */
}

/* Espera o ACCEPT do host. Devolve o socket do host (posse passa ao chamador) ou NULL. */
static rd_socket *wait_for_host(rd_server *srv, srv_pending *p)
{
    uint64_t deadline = rd_time_ms() + SRV_ANSWER_TIMEOUT_MS;
    for (;;) {
        rd_event_wait(p->ready, SRV_WAIT_SLICE_MS);
        bool give_up = atomic_load(&srv->stopping) || rd_time_ms() >= deadline;
        rd_mutex_lock(srv->pend_lock);
        if (p->state == PEND_DELIVERED || (p->state == PEND_WAITING && give_up)) {
            /* Entregue, ou desistimos antes de alguém reivindicar: sai da lista.
             * Se já foi REIVINDICADO, espera a entrega (o ACCEPT está a um
             * send de 1 byte de terminar) para não deixar o socket órfão. */
            pend_unlink_locked(srv, p);
            rd_socket *s = p->state == PEND_DELIVERED ? p->host_sock : NULL;
            rd_mutex_unlock(srv->pend_lock);
            return s;
        }
        rd_mutex_unlock(srv->pend_lock);
    }
}

static void handle_connect(srv_conn *c)
{
    rd_server *srv = c->srv;
    uint8_t raw[RD_RELAY_ID_LEN];
    char id[RD_ID_STR_SIZE];
    if (recv_request(srv, c->sock, raw, sizeof raw) != RD_OK || rd_relay_read_id(raw, id) != RD_OK) {
        send_status(c->sock, RD_RELAY_BAD_REQUEST);
        return;
    }
    rd_net_set_recv_timeout(c->sock, 0);   /* daqui em diante é sessão: sem prazo */

    srv_ctrl *k = reg_find(srv, id);
    if (k == NULL) {
        send_status(c->sock, RD_RELAY_OFFLINE);
        return;
    }
    srv_pending p = { .state = PEND_WAITING };
    rd_err err = rd_event_create(&p.ready);
    if (err == RD_OK) {
        err = rd_crypto_random(p.token, sizeof p.token);
    }
    if (err == RD_OK) {
        pend_add(srv, &p);
        uint8_t payload[RD_RELAY_CTRL_MAX];
        size_t plen = 0;
        err = rd_relay_pack_incoming(p.token, c->peer, payload, sizeof payload, &plen);
        if (err == RD_OK) {
            err = ctrl_send(k->tls, RD_RELAY_MSG_INCOMING, payload, plen);   /* fora de qualquer lock */
        }
    }
    ctrl_release(k);

    rd_socket *host = NULL;
    if (p.ready != NULL && err == RD_OK) {
        host = wait_for_host(srv, &p);
    } else if (p.ready != NULL) {
        rd_mutex_lock(srv->pend_lock);
        pend_unlink_locked(srv, &p);
        rd_mutex_unlock(srv->pend_lock);
    }
    rd_event_destroy(&p.ready);

    if (host == NULL) {
        rd_log_write(RD_LOG_INFO, "server", "%s -> %s: no answer", c->peer, id);
        send_status(c->sock, err == RD_OK ? RD_RELAY_NO_ANSWER : RD_RELAY_OFFLINE);
        return;
    }
    conn_watch(c, WATCH_PEER, host);
    if (atomic_load(&srv->stopping)) {   /* mesma janela do stop que no handle_control */
        conn_close(c, WATCH_PEER, &host);
        return;
    }
    send_status(c->sock, RD_RELAY_OK);
    rd_log_write(RD_LOG_INFO, "server", "relay start: %s -> %s", c->peer, id);
    relay_run(srv, c->sock, host);
    rd_log_write(RD_LOG_INFO, "server", "relay end: %s -> %s", c->peer, id);
    conn_close(c, WATCH_PEER, &host);
}

/* ------------------------------------------------------------------------ */
/* ACCEPT: host atendendo um pedido                                         */
/* ------------------------------------------------------------------------ */

static void handle_accept(srv_conn *c)
{
    rd_server *srv = c->srv;
    uint8_t token[RD_RELAY_TOKEN_SIZE];
    if (recv_request(srv, c->sock, token, sizeof token) != RD_OK) {
        return;
    }
    rd_net_set_recv_timeout(c->sock, 0);

    /* 1) Reivindica o pedido (só um ACCEPT por token, e só se ainda espera). */
    srv_pending *p = NULL;
    rd_mutex_lock(srv->pend_lock);
    for (srv_pending *it = srv->pending; it != NULL; it = it->next) {
        if (it->state == PEND_WAITING && memcmp(it->token, token, sizeof token) == 0) {
            it->state = PEND_CLAIMED;
            p = it;
            break;
        }
    }
    rd_mutex_unlock(srv->pend_lock);
    if (p == NULL) {
        send_status(c->sock, RD_RELAY_BAD_REQUEST);   /* token desconhecido ou expirado */
        return;
    }

    /* 2) Confirma ao host ANTES de entregar o socket: depois da entrega, quem
     * escreve nele é a thread do viewer. */
    uint8_t ok = RD_RELAY_OK;
    bool sent = rd_net_send_all(c->sock, &ok, 1) == RD_OK;

    /* 3) Entrega. O sinal vai DENTRO do lock: assim que soltarmos, o viewer pode
     * sair da espera e o `p` (que vive na stack dele) deixar de existir. */
    rd_socket *s = c->sock;
    conn_watch(c, WATCH_OWN, NULL);   /* a vigilância passa para a conexão do viewer */
    c->sock = NULL;
    if (!sent) {
        rd_net_close(&s);
    }
    rd_mutex_lock(srv->pend_lock);
    p->host_sock = s;
    p->state = PEND_DELIVERED;
    rd_event_set(p->ready);
    rd_mutex_unlock(srv->pend_lock);
}

/* ------------------------------------------------------------------------ */
/* Conexões e thread de aceite                                              */
/* ------------------------------------------------------------------------ */

static int conn_main(void *arg)
{
    srv_conn *c = arg;
    uint8_t pre[RD_RELAY_PREAMBLE_SIZE];
    rd_relay_kind kind;
    rd_net_set_recv_timeout(c->sock, SRV_PREAMBLE_TIMEOUT_MS);
    if (recv_request(c->srv, c->sock, pre, sizeof pre) == RD_OK && rd_relay_read_preamble(pre, &kind) == RD_OK) {
        switch (kind) {
        case RD_RELAY_KIND_CONTROL: handle_control(c); break;
        case RD_RELAY_KIND_CONNECT: handle_connect(c); break;
        case RD_RELAY_KIND_ACCEPT:  handle_accept(c);  break;
        }
    }
    if (c->sock != NULL) {
        conn_close(c, WATCH_OWN, &c->sock);
    }
    atomic_store(&c->done, true);
    return 0;
}

/* Junta e libera as conexões que já terminaram. */
static void reap(rd_server *srv, bool all)
{
    for (;;) {
        srv_conn *dead = NULL;
        rd_mutex_lock(srv->conns_lock);
        for (srv_conn **pp = &srv->conns; *pp != NULL; pp = &(*pp)->next) {
            if (all || atomic_load(&(*pp)->done)) {
                dead = *pp;
                *pp = dead->next;
                srv->nconns--;
                break;
            }
        }
        rd_mutex_unlock(srv->conns_lock);
        if (dead == NULL) {
            return;
        }
        rd_thread_join(&dead->thread, NULL);   /* fora do lock: o join pode demorar */
        free(dead);
    }
}

static int accept_thread(void *arg)
{
    rd_server *srv = arg;
    while (!atomic_load(&srv->stopping)) {
        reap(srv, false);
        rd_socket *s = NULL;
        char peer[RD_NET_ADDR_MAX];
        rd_err err = rd_net_accept(srv->listener, SRV_ACCEPT_POLL_MS, &s, peer);
        if (err == RD_ERR_TIMEOUT) {
            continue;
        }
        if (err != RD_OK) {
            rd_sleep_ms(100);
            continue;
        }
        srv_conn *c = calloc(1, sizeof *c);
        rd_mutex_lock(srv->conns_lock);
        bool full = srv->nconns >= SRV_MAX_CONNS;
        rd_mutex_unlock(srv->conns_lock);
        if (c == NULL || full) {
            rd_log_write(RD_LOG_WARN, "server", "refusing %s: connection limit", peer);
            rd_net_close(&s);
            free(c);
            continue;
        }
        c->srv = srv;
        c->sock = s;
        c->watch[WATCH_OWN] = s;
        memcpy(c->peer, peer, sizeof c->peer);
        atomic_init(&c->done, false);
        rd_mutex_lock(srv->conns_lock);
        c->next = srv->conns;
        srv->conns = c;
        srv->nconns++;
        rd_mutex_unlock(srv->conns_lock);
        if (rd_thread_create(conn_main, c, &c->thread) != RD_OK) {
            conn_close(c, WATCH_OWN, &c->sock);
            atomic_store(&c->done, true);   /* thread == NULL: o reap só libera */
        }
    }
    return 0;
}

rd_err rd_server_start(uint16_t port, const rd_identity *id, rd_server **out)
{
    if (id == NULL || out == NULL) {
        return RD_ERR_INVALID_ARG;
    }
    *out = NULL;
    rd_server *srv = calloc(1, sizeof *srv);
    if (srv == NULL) {
        return RD_ERR_NO_MEMORY;
    }
    srv->id = id;
    atomic_init(&srv->stopping, false);
    atomic_init(&srv->relays, 0);
    rd_err err = rd_mutex_create(&srv->conns_lock);
    if (err == RD_OK) {
        err = rd_mutex_create(&srv->reg_lock);
    }
    if (err == RD_OK) {
        err = rd_mutex_create(&srv->pend_lock);
    }
    if (err == RD_OK) {
        err = rd_net_listen(port, &srv->listener);
    }
    if (err == RD_OK) {
        err = rd_thread_create(accept_thread, srv, &srv->thread);
    }
    if (err != RD_OK) {
        rd_net_close(&srv->listener);
        rd_mutex_destroy(&srv->pend_lock);
        rd_mutex_destroy(&srv->reg_lock);
        rd_mutex_destroy(&srv->conns_lock);
        free(srv);
        return err;
    }
    *out = srv;
    return RD_OK;
}

void rd_server_stop(rd_server **psrv)
{
    if (psrv == NULL || *psrv == NULL) {
        return;
    }
    rd_server *srv = *psrv;
    atomic_store(&srv->stopping, true);
    rd_thread_join(&srv->thread, NULL);   /* para de aceitar (accept tem timeout) */

    /* Destrava todo mundo: shutdown não libera nada, só acorda quem espera. */
    rd_mutex_lock(srv->conns_lock);
    for (srv_conn *c = srv->conns; c != NULL; c = c->next) {
        for (int i = 0; i < WATCH_SLOTS; i++) {
            if (c->watch[i] != NULL) {
                rd_net_shutdown(c->watch[i]);
            }
        }
    }
    rd_mutex_unlock(srv->conns_lock);
    reap(srv, true);

    rd_net_close(&srv->listener);
    rd_mutex_destroy(&srv->pend_lock);
    rd_mutex_destroy(&srv->reg_lock);
    rd_mutex_destroy(&srv->conns_lock);
    free(srv);
    *psrv = NULL;
}

void rd_server_stats(rd_server *srv, size_t *online, size_t *relays)
{
    size_t n = 0;
    rd_mutex_lock(srv->reg_lock);
    for (const srv_ctrl *k = srv->ctrls; k != NULL; k = k->next) {
        n++;
    }
    rd_mutex_unlock(srv->reg_lock);
    if (online != NULL) {
        *online = n;
    }
    if (relays != NULL) {
        *relays = atomic_load(&srv->relays);
    }
}
