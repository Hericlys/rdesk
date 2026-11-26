/*
 * Teste de integração: host e viewer reais conversando via 127.0.0.1.
 * Exercita captura de tela, diff, compressão XPRESS, protocolo, descompressão
 * e o handshake de consentimento. Não injeta input (não mexe no seu mouse).
 * Requer uma sessão interativa do Windows (captura de tela).
 */
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>

#include "rd/platform/net.h"
#include "rd/platform/thread.h"
#include "rd/session/host.h"
#include "rd/session/viewer.h"
#include "rd_test.h"

enum { TEST_PORT = 47123 };

typedef struct host_obs {
    bool allow;
    atomic_int consents, started, ended, rejected;
} host_obs;

typedef struct viewer_obs {
    atomic_int connected, frames, closed;
    atomic_int close_err;
} viewer_obs;

static bool consent_cb(void *user, const char *peer)
{
    (void)peer;
    host_obs *o = user;
    atomic_fetch_add(&o->consents, 1);
    return o->allow;
}

static void host_cb(void *user, rd_host_event ev, const char *peer, rd_err err)
{
    (void)peer;
    (void)err;
    host_obs *o = user;
    if (ev == RD_HOST_SESSION_STARTED) {
        atomic_fetch_add(&o->started, 1);
    } else if (ev == RD_HOST_SESSION_ENDED) {
        atomic_fetch_add(&o->ended, 1);
    } else if (ev == RD_HOST_REJECTED) {
        atomic_fetch_add(&o->rejected, 1);
    }
}

static void viewer_cb(void *user, rd_viewer_event ev, rd_err err)
{
    viewer_obs *o = user;
    if (ev == RD_VIEWER_CONNECTED) {
        atomic_fetch_add(&o->connected, 1);
    } else if (ev == RD_VIEWER_FRAME) {
        atomic_fetch_add(&o->frames, 1);
    } else if (ev == RD_VIEWER_CLOSED) {
        atomic_store(&o->close_err, (int)err);
        atomic_fetch_add(&o->closed, 1);
    }
}

static bool wait_for(atomic_int *v, int target, uint32_t timeout_ms)
{
    uint64_t deadline = rd_time_ms() + timeout_ms;
    while (atomic_load(v) < target) {
        if (rd_time_ms() > deadline) {
            return false;
        }
        rd_sleep_ms(10);
    }
    return true;
}

static void test_loopback_session(rd_test_ctx *ctx)
{
    RD_REQUIRE(ctx, rd_net_init() == RD_OK);
    host_obs ho = { .allow = true };
    viewer_obs vo = { 0 };
    rd_host *host = NULL;
    rd_viewer *viewer = NULL;

    rd_host_callbacks hcb = { consent_cb, host_cb, &ho };
    RD_REQUIRE(ctx, rd_host_start(TEST_PORT, &hcb, &host) == RD_OK);
    rd_viewer_callbacks vcb = { viewer_cb, &vo };
    RD_REQUIRE(ctx, rd_viewer_start("127.0.0.1", TEST_PORT, &vcb, &viewer) == RD_OK);

    /* Pelo menos o frame inicial (tela inteira). Os seguintes só chegam se a
     * tela mudar: o host não envia nada quando nada mudou (economia de banda). */
    RD_CHECK(ctx, wait_for(&vo.frames, 1, 10000));
    RD_CHECK(ctx, atomic_load(&ho.consents) == 1 && atomic_load(&vo.connected) == 1);

    const uint8_t *px = NULL;
    uint32_t w = 0, h = 0;
    if (RD_CHECK(ctx, rd_viewer_lock_frame(viewer, &px, &w, &h))) {
        int nonzero = 0;
        for (size_t i = 0; i < (size_t)w * h * 4 && !nonzero; i += 4093) {
            nonzero = px[i] != 0;   /* amostra: a tela não pode ter chegado toda preta */
        }
        rd_viewer_unlock_frame(viewer);
        RD_CHECK(ctx, w > 0 && h > 0);
        RD_CHECK(ctx, nonzero);
    }

    rd_viewer_stop(&viewer);                         /* manda BYE */
    RD_CHECK(ctx, viewer == NULL);
    RD_CHECK(ctx, wait_for(&ho.ended, 1, 5000));     /* o host percebe o fim da sessão */
    rd_host_stop(&host);
    RD_CHECK(ctx, host == NULL);
    rd_net_cleanup();
}

static void test_rejected_connection(rd_test_ctx *ctx)
{
    RD_REQUIRE(ctx, rd_net_init() == RD_OK);
    host_obs ho = { .allow = false };
    viewer_obs vo = { 0 };
    rd_host *host = NULL;
    rd_viewer *viewer = NULL;

    rd_host_callbacks hcb = { consent_cb, host_cb, &ho };
    RD_REQUIRE(ctx, rd_host_start(TEST_PORT, &hcb, &host) == RD_OK);
    rd_viewer_callbacks vcb = { viewer_cb, &vo };
    RD_REQUIRE(ctx, rd_viewer_start("127.0.0.1", TEST_PORT, &vcb, &viewer) == RD_OK);

    RD_CHECK(ctx, wait_for(&vo.closed, 1, 10000));
    RD_CHECK(ctx, atomic_load(&vo.close_err) == RD_ERR_DENIED);
    RD_CHECK(ctx, atomic_load(&vo.frames) == 0);      /* nenhum pixel sem consentimento */
    RD_CHECK(ctx, atomic_load(&ho.rejected) == 1 && atomic_load(&ho.started) == 0);

    rd_viewer_stop(&viewer);
    rd_host_stop(&host);
    rd_net_cleanup();
}

static void test_port_in_use(rd_test_ctx *ctx)
{
    RD_REQUIRE(ctx, rd_net_init() == RD_OK);
    host_obs ho = { .allow = false };
    rd_host_callbacks hcb = { consent_cb, host_cb, &ho };
    rd_host *a = NULL, *b = NULL;
    RD_REQUIRE(ctx, rd_host_start(TEST_PORT, &hcb, &a) == RD_OK);
    RD_CHECK(ctx, rd_host_start(TEST_PORT, &hcb, &b) == RD_ERR_BUSY);
    RD_CHECK(ctx, b == NULL);
    rd_host_stop(&a);
    rd_net_cleanup();
}

static const rd_test_case CASES[] = {
    { "loopback_session",    test_loopback_session },
    { "rejected_connection", test_rejected_connection },
    { "port_in_use",         test_port_in_use },
};

const rd_test_case *rd_tests_session(size_t *count)
{
    *count = sizeof CASES / sizeof CASES[0];
    return CASES;
}
