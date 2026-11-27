/*
 * Testes do servidor de encontro/retransmissão SEM a sessão (host/viewer):
 * só servidor + cliente do relay + sockets. Por isso rodam também no Linux,
 * onde dá para usar o TSan (detector de condições de corrida) no servidor.
 *
 * Porta própria (47125) para não colidir com os testes de sessão.
 */

#include <stdatomic.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "rd/crypto/identity.h"
#include "rd/platform/net.h"
#include "rd/platform/thread.h"
#include "rd/server/server.h"
#include "rd/trust/known_hosts.h"
#include "rd_test.h"
#include "relay_client.h"

enum { SRV_TEST_PORT = 47125, WAIT_MS = 10000 };

/* O que o plantão do host recebe. Os callbacks rodam na thread do agente, o
 * teste roda na principal: o socket entregue passa pelo mutex e o evento
 * acorda o teste. */
typedef struct agent_obs {
    rd_mutex *lock;
    rd_event *online_ev;
    rd_event *incoming_ev;
    rd_socket *pipe;          /* protegido por lock */
    atomic_int online;        /* último status: 1 = cadastrado */
} agent_obs;

static void obs_incoming(void *user, rd_socket **s, const char *peer)
{
    (void)peer;
    agent_obs *o = user;
    rd_mutex_lock(o->lock);
    if (o->pipe == NULL) {
        o->pipe = *s;
        *s = NULL;   /* posse fica com o teste */
    }
    rd_mutex_unlock(o->lock);
    rd_event_set(o->incoming_ev);
}

static void obs_status(void *user, rd_err status)
{
    agent_obs *o = user;
    atomic_store(&o->online, status == RD_OK ? 1 : 0);
    rd_event_set(o->online_ev);
}

typedef struct srv_env {
    rd_identity *srv_id;
    rd_identity *host_id;
    char host_sid[RD_ID_STR_SIZE];
    rd_server *srv;
    rd_relay_agent *agent;
    agent_obs obs;
} srv_env;

static rd_socket *obs_take_pipe(agent_obs *o)
{
    rd_mutex_lock(o->lock);
    rd_socket *s = o->pipe;
    o->pipe = NULL;
    rd_mutex_unlock(o->lock);
    return s;
}

/* Servidor no ar + host cadastrado (status online). */
static bool env_up(rd_test_ctx *ctx, srv_env *e)
{
    memset(e, 0, sizeof *e);
    if (!RD_CHECK(ctx, rd_mutex_create(&e->obs.lock) == RD_OK) ||
        !RD_CHECK(ctx, rd_event_create(&e->obs.online_ev) == RD_OK) ||
        !RD_CHECK(ctx, rd_event_create(&e->obs.incoming_ev) == RD_OK) ||
        !RD_CHECK(ctx, rd_identity_generate(&e->srv_id) == RD_OK) ||
        !RD_CHECK(ctx, rd_identity_generate(&e->host_id) == RD_OK) ||
        !RD_CHECK(ctx, rd_server_start(SRV_TEST_PORT, e->srv_id, &e->srv) == RD_OK)) {
        return false;
    }
    uint8_t fp[RD_FP_SIZE];
    rd_identity_fingerprint(e->host_id, fp);
    rd_fp_to_id(fp, e->host_sid);

    rd_relay_agent_callbacks cb = { obs_incoming, obs_status, &e->obs };
    if (!RD_CHECK(ctx, rd_relay_agent_start("127.0.0.1", SRV_TEST_PORT, e->host_id, &cb,
                                            &e->agent) == RD_OK)) {
        return false;
    }
    uint64_t deadline = rd_time_ms() + WAIT_MS;
    while (atomic_load(&e->obs.online) == 0 && rd_time_ms() < deadline) {
        rd_event_wait(e->obs.online_ev, 200);
    }
    return RD_CHECK(ctx, atomic_load(&e->obs.online) == 1);
}

static void env_down(srv_env *e)
{
    rd_relay_agent_stop(&e->agent);   /* antes do servidor: o agente não fica reconectando */
    rd_server_stop(&e->srv);
    rd_socket *left = obs_take_pipe(&e->obs);
    rd_net_close(&left);
    rd_identity_destroy(&e->host_id);
    rd_identity_destroy(&e->srv_id);
    rd_event_destroy(&e->obs.incoming_ev);
    rd_event_destroy(&e->obs.online_ev);
    rd_mutex_destroy(&e->obs.lock);
}

/* Viewer disca o ID e o host recebe o outro lado do cano. */
static bool open_pipe(rd_test_ctx *ctx, srv_env *e, rd_socket **viewer, rd_socket **host)
{
    *viewer = NULL;
    *host = NULL;
    if (!RD_CHECK(ctx, rd_relay_dial_begin("127.0.0.1", SRV_TEST_PORT, e->host_sid, viewer) == RD_OK) ||
        !RD_CHECK(ctx, rd_relay_dial_finish(*viewer) == RD_OK)) {
        rd_net_close(viewer);
        return false;
    }
    uint64_t deadline = rd_time_ms() + WAIT_MS;
    while ((*host = obs_take_pipe(&e->obs)) == NULL && rd_time_ms() < deadline) {
        rd_event_wait(e->obs.incoming_ev, 200);
    }
    if (!RD_CHECK(ctx, *host != NULL)) {
        rd_net_close(viewer);
        return false;
    }
    /* Teste nunca trava para sempre: se o relay engolir bytes, recv falha. */
    rd_net_set_recv_timeout(*viewer, WAIT_MS);
    rd_net_set_recv_timeout(*host, WAIT_MS);
    return true;
}

/* Envia `len` bytes numa thread enquanto a principal recebe: com 1 MB, o envio
 * sozinho travaria quando os buffers do caminho enchessem. */
typedef struct sender_job {
    rd_socket *s;
    const uint8_t *buf;
    size_t len;
} sender_job;

static int sender_run(void *arg)
{
    sender_job *j = arg;
    return rd_net_send_all(j->s, j->buf, j->len) == RD_OK ? 0 : 1;
}

static bool transfer(rd_test_ctx *ctx, rd_socket *from, rd_socket *to, size_t len, uint8_t seed)
{
    uint8_t *out = malloc(len), *in = malloc(len);
    bool ok = RD_CHECK(ctx, out != NULL && in != NULL);
    if (ok) {
        for (size_t i = 0; i < len; i++) {
            out[i] = (uint8_t)(seed + i * 31u);
        }
        sender_job job = { from, out, len };
        rd_thread *t = NULL;
        ok = RD_CHECK(ctx, rd_thread_create(sender_run, &job, &t) == RD_OK);
        if (ok) {
            ok = RD_CHECK(ctx, rd_net_recv_all(to, in, len) == RD_OK);
            int ret = 1;
            rd_thread_join(&t, &ret);
            ok = RD_CHECK(ctx, ret == 0) && ok;
            ok = ok && RD_CHECK(ctx, memcmp(in, out, len) == 0);
        }
    }
    free(out);
    free(in);
    return ok;
}

static void test_relay_pipe(rd_test_ctx *ctx)
{
    srv_env e;
    if (env_up(ctx, &e)) {
        size_t online = 0, relays = 0;
        rd_server_stats(e.srv, &online, &relays);
        RD_CHECK(ctx, online == 1 && relays == 0);

        rd_socket *v = NULL, *h = NULL;
        if (open_pipe(ctx, &e, &v, &h)) {
            /* O servidor conta o cano logo DEPOIS de avisar os dois lados:
             * espera um pouco em vez de exigir na hora. */
            uint64_t deadline = rd_time_ms() + 2000;
            rd_server_stats(e.srv, &online, &relays);
            while (relays != 1 && rd_time_ms() < deadline) {
                rd_sleep_ms(10);
                rd_server_stats(e.srv, &online, &relays);
            }
            RD_CHECK(ctx, relays == 1);
            /* Nos dois sentidos, pequeno e grande (1 MB atravessa várias fatias da bomba). */
            transfer(ctx, v, h, 17, 1);
            transfer(ctx, h, v, 17, 2);
            transfer(ctx, v, h, 1u << 20, 3);
            transfer(ctx, h, v, 1u << 20, 4);

            /* Viewer fecha: o host percebe o fim do cano. */
            rd_net_close(&v);
            uint8_t b;
            RD_CHECK(ctx, rd_net_recv_all(h, &b, 1) == RD_ERR_CLOSED);
            rd_net_close(&h);
        }
    }
    env_down(&e);
}

static void test_offline_id(rd_test_ctx *ctx)
{
    srv_env e;
    if (env_up(ctx, &e)) {
        /* ID válido de outra identidade, que nunca se cadastrou. */
        rd_identity *other = NULL;
        RD_REQUIRE(ctx, rd_identity_generate(&other) == RD_OK);
        uint8_t fp[RD_FP_SIZE];
        char sid[RD_ID_STR_SIZE];
        rd_identity_fingerprint(other, fp);
        rd_fp_to_id(fp, sid);
        rd_identity_destroy(&other);

        rd_socket *v = NULL;
        RD_CHECK(ctx, rd_relay_dial_begin("127.0.0.1", SRV_TEST_PORT, sid, &v) == RD_OK);
        if (v != NULL) {
            RD_CHECK(ctx, rd_relay_dial_finish(v) == RD_ERR_OFFLINE);
            rd_net_close(&v);
        }
    }
    env_down(&e);
}

/* Desligar o servidor com um cano ativo derruba os dois lados (sem travar). */
static void test_stop_with_relay(rd_test_ctx *ctx)
{
    srv_env e;
    if (env_up(ctx, &e)) {
        rd_socket *v = NULL, *h = NULL;
        if (open_pipe(ctx, &e, &v, &h)) {
            transfer(ctx, v, h, 1000, 5);
            uint64_t t0 = rd_time_ms();
            rd_server_stop(&e.srv);
            RD_CHECK(ctx, rd_time_ms() - t0 < 3000);
            uint8_t b;
            RD_CHECK(ctx, rd_net_recv_all(v, &b, 1) == RD_ERR_CLOSED);
            RD_CHECK(ctx, rd_net_recv_all(h, &b, 1) == RD_ERR_CLOSED);
            rd_net_close(&v);
            rd_net_close(&h);
        }
    }
    env_down(&e);
}

/* Lixo no lugar do preâmbulo: o servidor fecha a conexão e continua no ar. */
static void test_garbage_client(rd_test_ctx *ctx)
{
    srv_env e;
    if (env_up(ctx, &e)) {
        rd_socket *s = NULL;
        RD_CHECK(ctx, rd_net_connect("127.0.0.1", SRV_TEST_PORT, 2000, &s) == RD_OK);
        if (s != NULL) {
            static const char junk[] = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
            rd_net_set_recv_timeout(s, WAIT_MS);
            RD_CHECK(ctx, rd_net_send_all(s, junk, sizeof junk - 1) == RD_OK);
            uint8_t buf[16];
            rd_err r = rd_net_recv_all(s, buf, sizeof buf);
            RD_CHECK(ctx, r == RD_ERR_CLOSED);
            rd_net_close(&s);
        }
        /* E um viewer de verdade ainda consegue usar o servidor. */
        rd_socket *v = NULL, *h = NULL;
        if (open_pipe(ctx, &e, &v, &h)) {
            transfer(ctx, h, v, 64, 6);
            rd_net_close(&v);
            rd_net_close(&h);
        }
    }
    env_down(&e);
}

static const rd_test_case CASES[] = {
    { "relay_pipe",       test_relay_pipe       },
    { "offline_id",       test_offline_id       },
    { "stop_with_relay",  test_stop_with_relay  },
    { "garbage_client",   test_garbage_client   },
};

const rd_test_case *rd_tests_server(size_t *count)
{
    *count = sizeof CASES / sizeof CASES[0];
    return CASES;
}
