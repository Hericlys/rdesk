/*
 * Teste de integração: host e viewer reais conversando via 127.0.0.1.
 * Exercita TLS 1.3 com autenticação mútua, captura de tela, diff, compressão
 * XPRESS, protocolo, descompressão e o handshake de consentimento. Não
 * injeta input (não mexe no seu mouse). Requer uma sessão interativa do
 * Windows (captura de tela). Rede/cripto inicializadas em test_main.c.
 */
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "rd/crypto/identity.h"
#include "rd/platform/net.h"
#include "rd/platform/thread.h"
#include "rd/session/host.h"
#include "rd/session/viewer.h"
#include "rd_test.h"

enum { TEST_PORT = 47123 };

typedef struct host_obs {
    bool allow;
    char expect_id[RD_ID_STR_SIZE];   /* ID do viewer que o host deve mostrar */
    atomic_int consents, started, ended, rejected, id_mismatch;
} host_obs;

typedef struct viewer_obs {
    bool trust;
    uint8_t expect_fp[RD_FP_SIZE];    /* chave que o viewer deve ver no host */
    atomic_int connected, frames, closed, verifies, fp_mismatch;
    atomic_int close_err;
} viewer_obs;

static bool consent_cb(void *user, const char *peer, const char *peer_id)
{
    (void)peer;
    host_obs *o = user;
    if (strcmp(peer_id, o->expect_id) != 0) {
        atomic_fetch_add(&o->id_mismatch, 1);
    }
    atomic_fetch_add(&o->consents, 1);
    return o->allow;
}

static void host_cb(void *user, rd_host_event ev, const char *peer, const char *peer_id, rd_err err)
{
    (void)peer;
    (void)peer_id;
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

static bool verify_cb(void *user, const char *host, const uint8_t fp[RD_FP_SIZE])
{
    (void)host;
    viewer_obs *o = user;
    if (memcmp(fp, o->expect_fp, RD_FP_SIZE) != 0) {
        atomic_fetch_add(&o->fp_mismatch, 1);
    }
    atomic_fetch_add(&o->verifies, 1);
    return o->trust;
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

/* Identidades novas por teste + expectativas cruzadas (cada lado deve ver a chave do outro). */
typedef struct pair {
    rd_identity *host_id, *viewer_id;
} pair;

static bool pair_init(pair *p, host_obs *ho, viewer_obs *vo)
{
    if (rd_identity_generate(&p->host_id) != RD_OK ||
        rd_identity_generate(&p->viewer_id) != RD_OK) {
        return false;
    }
    uint8_t vfp[RD_FP_SIZE];
    rd_identity_fingerprint(p->viewer_id, vfp);
    rd_fp_to_id(vfp, ho->expect_id);
    rd_identity_fingerprint(p->host_id, vo->expect_fp);
    return true;
}

static void pair_free(pair *p)
{
    rd_identity_destroy(&p->host_id);
    rd_identity_destroy(&p->viewer_id);
}

static void run_loopback(rd_test_ctx *ctx, bool expect_h264)
{
    host_obs ho = { .allow = true };
    viewer_obs vo = { .trust = true };
    pair p = { 0 };
    rd_host *host = NULL;
    rd_viewer *viewer = NULL;
    RD_REQUIRE(ctx, pair_init(&p, &ho, &vo));

    rd_host_callbacks hcb = { consent_cb, host_cb, &ho };
    RD_REQUIRE(ctx, rd_host_start(TEST_PORT, p.host_id, &hcb, &host) == RD_OK);
    rd_viewer_callbacks vcb = { viewer_cb, verify_cb, &vo };
    RD_REQUIRE(ctx, rd_viewer_start("127.0.0.1", TEST_PORT, p.viewer_id, &vcb, &viewer) == RD_OK);

    /* Pelo menos o frame inicial (tela inteira). Os seguintes só chegam se a
     * tela mudar: o host não envia nada quando nada mudou (economia de banda). */
    RD_CHECK(ctx, wait_for(&vo.frames, 1, 10000));
    RD_CHECK(ctx, atomic_load(&vo.verifies) == 1 && atomic_load(&vo.fp_mismatch) == 0);
    RD_CHECK(ctx, atomic_load(&ho.consents) == 1 && atomic_load(&ho.id_mismatch) == 0);
    RD_CHECK(ctx, atomic_load(&vo.connected) == 1);
    RD_CHECK(ctx, rd_viewer_is_h264(viewer) == expect_h264);   /* codec negociado certo */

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
    pair_free(&p);
}

/* Caminho principal do M3: o viewer anuncia H.264 e o host codifica. */
static void test_loopback_session(rd_test_ctx *ctx)
{
    run_loopback(ctx, true);
}

/* Viewer sem decoder (como um RDesk M2): o host cai para tiles e funciona igual. */
static void test_loopback_tiles_fallback(rd_test_ctx *ctx)
{
    _putenv_s("RDESK_NO_H264", "1");
    run_loopback(ctx, false);
    _putenv_s("RDESK_NO_H264", "");   /* valor vazio remove a variável */
}

static void test_rejected_connection(rd_test_ctx *ctx)
{
    host_obs ho = { .allow = false };
    viewer_obs vo = { .trust = true };
    pair p = { 0 };
    rd_host *host = NULL;
    rd_viewer *viewer = NULL;
    RD_REQUIRE(ctx, pair_init(&p, &ho, &vo));

    rd_host_callbacks hcb = { consent_cb, host_cb, &ho };
    RD_REQUIRE(ctx, rd_host_start(TEST_PORT, p.host_id, &hcb, &host) == RD_OK);
    rd_viewer_callbacks vcb = { viewer_cb, verify_cb, &vo };
    RD_REQUIRE(ctx, rd_viewer_start("127.0.0.1", TEST_PORT, p.viewer_id, &vcb, &viewer) == RD_OK);

    RD_CHECK(ctx, wait_for(&vo.closed, 1, 10000));
    RD_CHECK(ctx, atomic_load(&vo.close_err) == RD_ERR_DENIED);
    RD_CHECK(ctx, atomic_load(&vo.frames) == 0);      /* nenhum pixel sem consentimento */
    RD_CHECK(ctx, wait_for(&ho.rejected, 1, 5000));
    RD_CHECK(ctx, atomic_load(&ho.started) == 0);

    rd_viewer_stop(&viewer);
    rd_host_stop(&host);
    pair_free(&p);
}

/* O usuário do viewer não confirma o ID do host (ex.: TOFU acusou chave
 * trocada): a conexão cai antes do HELLO e o host nem chega a perguntar. */
static void test_untrusted_host(rd_test_ctx *ctx)
{
    host_obs ho = { .allow = true };
    viewer_obs vo = { .trust = false };
    pair p = { 0 };
    rd_host *host = NULL;
    rd_viewer *viewer = NULL;
    RD_REQUIRE(ctx, pair_init(&p, &ho, &vo));

    rd_host_callbacks hcb = { consent_cb, host_cb, &ho };
    RD_REQUIRE(ctx, rd_host_start(TEST_PORT, p.host_id, &hcb, &host) == RD_OK);
    rd_viewer_callbacks vcb = { viewer_cb, verify_cb, &vo };
    RD_REQUIRE(ctx, rd_viewer_start("127.0.0.1", TEST_PORT, p.viewer_id, &vcb, &viewer) == RD_OK);

    RD_CHECK(ctx, wait_for(&vo.closed, 1, 10000));
    RD_CHECK(ctx, atomic_load(&vo.close_err) == RD_ERR_UNTRUSTED);
    RD_CHECK(ctx, atomic_load(&vo.frames) == 0);
    rd_viewer_stop(&viewer);
    rd_sleep_ms(200);   /* dá tempo de o host processar o fechamento */
    RD_CHECK(ctx, atomic_load(&ho.consents) == 0);   /* nenhum diálogo apareceu no host */
    rd_host_stop(&host);
    pair_free(&p);
}

/* Nada escutando na porta: o erro tem que ser "recusado" (RD_ERR_NOT_FOUND),
 * não "sem resposta", para a UI apontar o problema certo ao usuário. */
static void test_nothing_listening(rd_test_ctx *ctx)
{
    viewer_obs vo = { .trust = true };
    rd_identity *id = NULL;
    rd_viewer *viewer = NULL;
    RD_REQUIRE(ctx, rd_identity_generate(&id) == RD_OK);
    rd_viewer_callbacks vcb = { viewer_cb, verify_cb, &vo };
    RD_REQUIRE(ctx, rd_viewer_start("127.0.0.1", TEST_PORT + 1, id, &vcb, &viewer) == RD_OK);
    RD_CHECK(ctx, wait_for(&vo.closed, 1, 10000));
    RD_CHECK(ctx, atomic_load(&vo.close_err) == RD_ERR_NOT_FOUND);
    RD_CHECK(ctx, atomic_load(&vo.verifies) == 0);   /* nem chegou a perguntar o ID */
    rd_viewer_stop(&viewer);
    rd_identity_destroy(&id);
}

static void test_port_in_use(rd_test_ctx *ctx)
{
    host_obs ho = { .allow = false };
    rd_identity *id = NULL;
    RD_REQUIRE(ctx, rd_identity_generate(&id) == RD_OK);
    rd_host_callbacks hcb = { consent_cb, host_cb, &ho };
    rd_host *a = NULL, *b = NULL;
    RD_REQUIRE(ctx, rd_host_start(TEST_PORT, id, &hcb, &a) == RD_OK);
    RD_CHECK(ctx, rd_host_start(TEST_PORT, id, &hcb, &b) == RD_ERR_BUSY);
    RD_CHECK(ctx, b == NULL);
    rd_host_stop(&a);
    rd_identity_destroy(&id);
}

static const rd_test_case CASES[] = {
    { "loopback_session",    test_loopback_session },
    { "tiles_fallback",      test_loopback_tiles_fallback },
    { "rejected_connection", test_rejected_connection },
    { "untrusted_host",      test_untrusted_host },
    { "nothing_listening",   test_nothing_listening },
    { "port_in_use",         test_port_in_use },
};

const rd_test_case *rd_tests_session(size_t *count)
{
    *count = sizeof CASES / sizeof CASES[0];
    return CASES;
}
