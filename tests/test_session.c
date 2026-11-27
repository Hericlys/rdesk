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
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "rd/crypto/identity.h"
#include "rd/platform/net.h"
#include "rd/platform/thread.h"
#include "rd/session/host.h"
#include "rd/server/server.h"
#include "rd/session/viewer.h"
#include "rd_test.h"

enum { TEST_PORT = 47123 };

typedef struct host_obs {
    bool allow;
    bool unattended;                  /* acesso não supervisionado ligado? */
    char expect_id[RD_ID_STR_SIZE];   /* ID do viewer que o host deve mostrar */
    atomic_int consents, started, ended, rejected, id_mismatch;
    atomic_int auth_calls, started_unattended, auth_failed;
    atomic_int relay_online, relay_offline, via_relay_consents;   /* M4 */
} host_obs;

typedef struct viewer_obs {
    bool trust;
    uint8_t expect_fp[RD_FP_SIZE];    /* chave que o viewer deve ver no host */
    atomic_int connected, frames, closed, verifies, fp_mismatch, monitors, resized;
    atomic_int close_err;
} viewer_obs;

static const char GOOD_PW[] = "senha-de-teste-123";

/* Política do "app" de teste: confere com uma senha fixa (comparação simples
 * aqui; o hash PBKDF2 tem teste próprio em test_crypto.c). */
static rd_auth_status auth_cb(void *user, const char *password)
{
    host_obs *o = user;
    atomic_fetch_add(&o->auth_calls, 1);
    if (!o->unattended) {
        return RD_AUTH_DISABLED;
    }
    return strcmp(password, GOOD_PW) == 0 ? RD_AUTH_OK : RD_AUTH_WRONG;
}

static bool consent_cb(void *user, const char *peer, const char *peer_id)
{
    host_obs *o = user;
    if (strstr(peer, "(via servidor)") != NULL) {
        atomic_fetch_add(&o->via_relay_consents, 1);   /* o usuário vê que veio pela internet */
    }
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
    } else if (ev == RD_HOST_SESSION_STARTED_UNATTENDED) {
        atomic_fetch_add(&o->started_unattended, 1);
    } else if (ev == RD_HOST_AUTH_FAILED) {
        atomic_fetch_add(&o->auth_failed, 1);
    } else if (ev == RD_HOST_RELAY_STATUS) {
        atomic_fetch_add(err == RD_OK ? &o->relay_online : &o->relay_offline, 1);
    }
}

static void viewer_cb(void *user, rd_viewer_event ev, rd_err err)
{
    viewer_obs *o = user;
    if (ev == RD_VIEWER_MONITORS) {
        atomic_fetch_add(&o->monitors, 1);
    } else if (ev == RD_VIEWER_RESIZED) {
        atomic_fetch_add(&o->resized, 1);
    } else if (ev == RD_VIEWER_CONNECTED) {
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

    rd_host_callbacks hcb = { .consent = consent_cb, .event = host_cb, .auth = auth_cb, .user = &ho };
    RD_REQUIRE(ctx, rd_host_start(TEST_PORT, p.host_id, &hcb, &host) == RD_OK);
    rd_viewer_callbacks vcb = { .event = viewer_cb, .verify = verify_cb, .user = &vo };
    RD_REQUIRE(ctx, rd_viewer_start("127.0.0.1", TEST_PORT, p.viewer_id, NULL, &vcb, &viewer) == RD_OK);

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

    rd_host_callbacks hcb = { .consent = consent_cb, .event = host_cb, .auth = auth_cb, .user = &ho };
    RD_REQUIRE(ctx, rd_host_start(TEST_PORT, p.host_id, &hcb, &host) == RD_OK);
    rd_viewer_callbacks vcb = { .event = viewer_cb, .verify = verify_cb, .user = &vo };
    RD_REQUIRE(ctx, rd_viewer_start("127.0.0.1", TEST_PORT, p.viewer_id, NULL, &vcb, &viewer) == RD_OK);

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

    rd_host_callbacks hcb = { .consent = consent_cb, .event = host_cb, .auth = auth_cb, .user = &ho };
    RD_REQUIRE(ctx, rd_host_start(TEST_PORT, p.host_id, &hcb, &host) == RD_OK);
    rd_viewer_callbacks vcb = { .event = viewer_cb, .verify = verify_cb, .user = &vo };
    RD_REQUIRE(ctx, rd_viewer_start("127.0.0.1", TEST_PORT, p.viewer_id, NULL, &vcb, &viewer) == RD_OK);

    RD_CHECK(ctx, wait_for(&vo.closed, 1, 10000));
    RD_CHECK(ctx, atomic_load(&vo.close_err) == RD_ERR_UNTRUSTED);
    RD_CHECK(ctx, atomic_load(&vo.frames) == 0);
    rd_viewer_stop(&viewer);
    rd_sleep_ms(200);   /* dá tempo de o host processar o fechamento */
    RD_CHECK(ctx, atomic_load(&ho.consents) == 0);   /* nenhum diálogo apareceu no host */
    rd_host_stop(&host);
    pair_free(&p);
}

/* Uma conexão com senha; devolve o erro de fechamento (ou RD_OK se conectou). */
static rd_err run_password(rd_test_ctx *ctx, host_obs *ho, rd_host *host, const pair *p,
                           const char *password, bool *connected)
{
    viewer_obs vo = { .trust = true };
    rd_identity_fingerprint(p->host_id, vo.expect_fp);
    rd_viewer *viewer = NULL;
    rd_viewer_callbacks vcb = { .event = viewer_cb, .verify = verify_cb, .user = &vo };
    (void)host;
    (void)ho;
    if (!RD_CHECK(ctx, rd_viewer_start("127.0.0.1", TEST_PORT, p->viewer_id, password, &vcb,
                                       &viewer) == RD_OK)) {
        return RD_ERR_PLATFORM;
    }
    /* Espera conectar (frame) ou fechar, o que vier primeiro. */
    uint64_t deadline = rd_time_ms() + 10000;
    while (atomic_load(&vo.frames) == 0 && atomic_load(&vo.closed) == 0 && rd_time_ms() < deadline) {
        rd_sleep_ms(10);
    }
    *connected = atomic_load(&vo.frames) > 0;
    rd_err err = atomic_load(&vo.closed) ? (rd_err)atomic_load(&vo.close_err) : RD_OK;
    rd_viewer_stop(&viewer);
    return err;
}

static void test_unattended_password(rd_test_ctx *ctx)
{
    host_obs ho = { .allow = false, .unattended = true };   /* allow=false: o aceite NÃO pode ser usado */
    viewer_obs dummy = { 0 };
    pair p = { 0 };
    rd_host *host = NULL;
    RD_REQUIRE(ctx, pair_init(&p, &ho, &dummy));
    rd_host_callbacks hcb = { .consent = consent_cb, .event = host_cb, .auth = auth_cb, .user = &ho };
    RD_REQUIRE(ctx, rd_host_start(TEST_PORT, p.host_id, &hcb, &host) == RD_OK);

    /* Senha certa: entra direto, sem pedido de aceite. */
    bool connected = false;
    RD_CHECK(ctx, run_password(ctx, &ho, host, &p, GOOD_PW, &connected) == RD_OK);
    RD_CHECK(ctx, connected);
    RD_CHECK(ctx, atomic_load(&ho.started_unattended) == 1 && atomic_load(&ho.consents) == 0);
    RD_CHECK(ctx, wait_for(&ho.ended, 1, 5000));

    /* Senha errada: recusada, sem diálogo e com evento para o host avisar o usuário. */
    RD_CHECK(ctx, run_password(ctx, &ho, host, &p, "senha-errada", &connected) == RD_ERR_AUTH);
    RD_CHECK(ctx, !connected);
    RD_CHECK(ctx, wait_for(&ho.auth_failed, 1, 5000));
    RD_CHECK(ctx, atomic_load(&ho.consents) == 0);

    /* Mais 4 erros -> 5 seguidos -> bloqueado; até a senha CERTA é recusada agora. */
    for (int i = 0; i < 4; i++) {
        run_password(ctx, &ho, host, &p, "outra-errada", &connected);
    }
    int calls_before = atomic_load(&ho.auth_calls);
    RD_CHECK(ctx, run_password(ctx, &ho, host, &p, GOOD_PW, &connected) == RD_ERR_LOCKED);
    RD_CHECK(ctx, !connected);
    RD_CHECK(ctx, atomic_load(&ho.auth_calls) == calls_before);   /* nem calculou o hash */

    rd_host_stop(&host);
    pair_free(&p);
}

/* Acesso não supervisionado DESLIGADO: a senha é ignorada e cai no aceite manual. */
static void test_password_when_disabled(rd_test_ctx *ctx)
{
    host_obs ho = { .allow = true, .unattended = false };
    viewer_obs dummy = { 0 };
    pair p = { 0 };
    rd_host *host = NULL;
    RD_REQUIRE(ctx, pair_init(&p, &ho, &dummy));
    rd_host_callbacks hcb = { .consent = consent_cb, .event = host_cb, .auth = auth_cb, .user = &ho };
    RD_REQUIRE(ctx, rd_host_start(TEST_PORT, p.host_id, &hcb, &host) == RD_OK);
    bool connected = false;
    RD_CHECK(ctx, run_password(ctx, &ho, host, &p, GOOD_PW, &connected) == RD_OK);
    RD_CHECK(ctx, connected);
    RD_CHECK(ctx, atomic_load(&ho.consents) == 1);              /* perguntou ao usuário */
    RD_CHECK(ctx, atomic_load(&ho.started_unattended) == 0);
    rd_host_stop(&host);
    pair_free(&p);
}

/* Lista de telas e troca de tela (este PC de desenvolvimento tem 2 monitores;
 * com 1 só, a parte da troca é pulada). */
static void test_monitor_switch(rd_test_ctx *ctx)
{
    host_obs ho = { .allow = true };
    viewer_obs vo = { .trust = true };
    pair p = { 0 };
    rd_host *host = NULL;
    rd_viewer *viewer = NULL;
    RD_REQUIRE(ctx, pair_init(&p, &ho, &vo));
    rd_host_callbacks hcb = { .consent = consent_cb, .event = host_cb, .auth = auth_cb, .user = &ho };
    RD_REQUIRE(ctx, rd_host_start(TEST_PORT, p.host_id, &hcb, &host) == RD_OK);
    rd_viewer_callbacks vcb = { .event = viewer_cb, .verify = verify_cb, .user = &vo };
    RD_REQUIRE(ctx, rd_viewer_start("127.0.0.1", TEST_PORT, p.viewer_id, NULL, &vcb, &viewer) == RD_OK);

    RD_CHECK(ctx, wait_for(&vo.frames, 1, 10000));
    rd_msg_monitors m;
    if (RD_CHECK(ctx, wait_for(&vo.monitors, 1, 5000) && rd_viewer_get_monitors(viewer, &m))) {
        RD_CHECK(ctx, m.count >= 1 && m.current == 0 && m.mon[0].primary);
        printf("      %u tela(s)\n", (unsigned)m.count);
        if (m.count >= 2) {
            RD_CHECK(ctx, rd_viewer_select_monitor(viewer, 1) == RD_OK);
            RD_CHECK(ctx, wait_for(&vo.monitors, 2, 5000));
            rd_msg_monitors after;
            RD_CHECK(ctx, rd_viewer_get_monitors(viewer, &after) && after.current == 1);
            /* O framebuffer passa a ter o tamanho da tela 2 (pares, por causa do H.264). */
            int frames = atomic_load(&vo.frames);
            RD_CHECK(ctx, wait_for(&vo.frames, frames + 1, 5000));
            const uint8_t *px = NULL;
            uint32_t w = 0, h = 0;
            if (RD_CHECK(ctx, rd_viewer_lock_frame(viewer, &px, &w, &h))) {
                rd_viewer_unlock_frame(viewer);
                RD_CHECK(ctx, w == (m.mon[1].w & ~1u) && h == (m.mon[1].h & ~1u));
                printf("      trocou para a tela 2: %ux%u\n", w, h);
            }
            /* Índice inexistente é ignorado (não derruba a sessão). */
            RD_CHECK(ctx, rd_viewer_select_monitor(viewer, 9) == RD_OK);
            rd_sleep_ms(300);
            RD_CHECK(ctx, atomic_load(&vo.closed) == 0);
        }
    }
    rd_viewer_stop(&viewer);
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
    rd_viewer_callbacks vcb = { .event = viewer_cb, .verify = verify_cb, .user = &vo };
    RD_REQUIRE(ctx, rd_viewer_start("127.0.0.1", TEST_PORT + 1, id, NULL, &vcb, &viewer) == RD_OK);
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
    rd_host_callbacks hcb = { .consent = consent_cb, .event = host_cb, .auth = auth_cb, .user = &ho };
    rd_host *a = NULL, *b = NULL;
    RD_REQUIRE(ctx, rd_host_start(TEST_PORT, id, &hcb, &a) == RD_OK);
    RD_CHECK(ctx, rd_host_start(TEST_PORT, id, &hcb, &b) == RD_ERR_BUSY);
    RD_CHECK(ctx, b == NULL);
    rd_host_stop(&a);
    rd_identity_destroy(&id);
}

/* ------------------------------------------------------------------------ */
/* M4: servidor de encontro + retransmissão, tudo real em 127.0.0.1           */
/* ------------------------------------------------------------------------ */

enum { RELAY_TEST_PORT = 47124 };

typedef struct relay_env {
    pair p;
    rd_identity *srv_id;
    rd_server *srv;
    rd_host *host;
    char host_id[RD_ID_STR_SIZE];
} relay_env;

/* Servidor no ar + host de plantão nele. */
static bool relay_env_up(rd_test_ctx *ctx, relay_env *e, host_obs *ho, viewer_obs *vo)
{
    if (!RD_CHECK(ctx, pair_init(&e->p, ho, vo)) ||
        !RD_CHECK(ctx, rd_identity_generate(&e->srv_id) == RD_OK) ||
        !RD_CHECK(ctx, rd_server_start(RELAY_TEST_PORT, e->srv_id, &e->srv) == RD_OK)) {
        return false;
    }
    uint8_t fp[RD_FP_SIZE];
    rd_identity_fingerprint(e->p.host_id, fp);
    rd_fp_to_id(fp, e->host_id);
    rd_host_callbacks hcb = { .consent = consent_cb, .event = host_cb, .auth = auth_cb, .user = ho };
    return RD_CHECK(ctx, rd_host_start(TEST_PORT, e->p.host_id, &hcb, &e->host) == RD_OK) &&
           RD_CHECK(ctx, rd_host_set_relay(e->host, "127.0.0.1", RELAY_TEST_PORT) == RD_OK) &&
           RD_CHECK(ctx, wait_for(&ho->relay_online, 1, 10000));
}

static void relay_env_down(relay_env *e)
{
    rd_host_stop(&e->host);
    rd_server_stop(&e->srv);
    rd_identity_destroy(&e->srv_id);
    pair_free(&e->p);
}

/* Caminho completo: o viewer digita o ID (do jeito "relaxado": minúsculo e
 * sem hífen), o servidor apresenta os dois e retransmite a sessão inteira. */
static void test_relay_session(rd_test_ctx *ctx)
{
    host_obs ho = { .allow = true };
    viewer_obs vo = { .trust = true };
    relay_env e = { 0 };
    rd_viewer *viewer = NULL;
    if (relay_env_up(ctx, &e, &ho, &vo)) {
        size_t online = 0, relays = 0;
        rd_server_stats(e.srv, &online, &relays);
        RD_CHECK(ctx, online == 1 && relays == 0);

        char typed[32];
        size_t n = 0;
        for (const char *c = e.host_id; *c != '\0'; c++) {
            if (*c != '-') {
                typed[n++] = (char)(*c >= 'A' && *c <= 'Z' ? *c - 'A' + 'a' : *c);
            }
        }
        typed[n] = '\0';
        rd_viewer_callbacks vcb = { .event = viewer_cb, .verify = verify_cb, .user = &vo };
        RD_REQUIRE(ctx, rd_viewer_start_relay("127.0.0.1", RELAY_TEST_PORT, typed, e.p.viewer_id, NULL,
                                              &vcb, &viewer) == RD_OK);
        RD_CHECK(ctx, wait_for(&vo.frames, 1, 15000));
        RD_CHECK(ctx, atomic_load(&vo.connected) == 1);
        /* ID conferido automaticamente contra a chave: sem diálogo de confirmação. */
        RD_CHECK(ctx, atomic_load(&vo.verifies) == 0);
        RD_CHECK(ctx, atomic_load(&ho.consents) == 1 && atomic_load(&ho.id_mismatch) == 0);
        RD_CHECK(ctx, atomic_load(&ho.via_relay_consents) == 1);
        rd_server_stats(e.srv, &online, &relays);
        RD_CHECK(ctx, relays == 1);

        rd_viewer_stop(&viewer);
        RD_CHECK(ctx, wait_for(&ho.ended, 1, 5000));
    }
    rd_viewer_stop(&viewer);
    relay_env_down(&e);
}

/* ID que não está no servidor: erro específico, rápido, sem tocar no host. */
static void test_relay_offline(rd_test_ctx *ctx)
{
    host_obs ho = { .allow = true };
    viewer_obs vo = { .trust = true };
    relay_env e = { 0 };
    rd_viewer *viewer = NULL;
    if (relay_env_up(ctx, &e, &ho, &vo)) {
        rd_viewer_callbacks vcb = { .event = viewer_cb, .verify = verify_cb, .user = &vo };
        RD_REQUIRE(ctx, rd_viewer_start_relay("127.0.0.1", RELAY_TEST_PORT, "0000-0000-0000-0000",
                                              e.p.viewer_id, NULL, &vcb, &viewer) == RD_OK);
        RD_CHECK(ctx, wait_for(&vo.closed, 1, 10000));
        RD_CHECK(ctx, atomic_load(&vo.close_err) == RD_ERR_OFFLINE);
        RD_CHECK(ctx, atomic_load(&ho.consents) == 0);
    }
    rd_viewer_stop(&viewer);
    relay_env_down(&e);
}

/* Servidor cai e volta: o host avisa que ficou offline e se recadastra sozinho. */
static void test_relay_reconnect(rd_test_ctx *ctx)
{
    host_obs ho = { .allow = true };
    viewer_obs vo = { .trust = true };
    relay_env e = { 0 };
    if (relay_env_up(ctx, &e, &ho, &vo)) {
        rd_server_stop(&e.srv);
        RD_CHECK(ctx, wait_for(&ho.relay_offline, 1, 10000));
        RD_REQUIRE(ctx, rd_server_start(RELAY_TEST_PORT, e.srv_id, &e.srv) == RD_OK);
        RD_CHECK(ctx, wait_for(&ho.relay_online, 2, 15000));   /* backoff de 2-4 s */
        size_t online = 0;
        rd_server_stats(e.srv, &online, NULL);
        RD_CHECK(ctx, online == 1);
    }
    relay_env_down(&e);
}

/* Desligar o servidor no meio de uma sessão derruba tudo sem travar ninguém. */
static void test_relay_server_stop_mid_session(rd_test_ctx *ctx)
{
    host_obs ho = { .allow = true };
    viewer_obs vo = { .trust = true };
    relay_env e = { 0 };
    rd_viewer *viewer = NULL;
    if (relay_env_up(ctx, &e, &ho, &vo)) {
        rd_viewer_callbacks vcb = { .event = viewer_cb, .verify = verify_cb, .user = &vo };
        RD_REQUIRE(ctx, rd_viewer_start_relay("127.0.0.1", RELAY_TEST_PORT, e.host_id, e.p.viewer_id,
                                              NULL, &vcb, &viewer) == RD_OK);
        RD_CHECK(ctx, wait_for(&vo.frames, 1, 15000));
        uint64_t t0 = rd_time_ms();
        rd_server_stop(&e.srv);
        RD_CHECK(ctx, rd_time_ms() - t0 < 3000);   /* stop não espera sessões terminarem sozinhas */
        RD_CHECK(ctx, wait_for(&vo.closed, 1, 10000));
        RD_CHECK(ctx, wait_for(&ho.ended, 1, 10000));
    }
    rd_viewer_stop(&viewer);
    relay_env_down(&e);
}

/* Servidor fora do ar: erro de conexão com o SERVIDOR (não "PC offline"). */
static void test_relay_server_down(rd_test_ctx *ctx)
{
    viewer_obs vo = { .trust = true };
    rd_identity *id = NULL;
    rd_viewer *viewer = NULL;
    RD_REQUIRE(ctx, rd_identity_generate(&id) == RD_OK);
    rd_viewer_callbacks vcb = { .event = viewer_cb, .verify = verify_cb, .user = &vo };
    RD_REQUIRE(ctx, rd_viewer_start_relay("127.0.0.1", RELAY_TEST_PORT, "0000-0000-0000-0000", id, NULL,
                                          &vcb, &viewer) == RD_OK);
    RD_CHECK(ctx, wait_for(&vo.closed, 1, 10000));
    RD_CHECK(ctx, atomic_load(&vo.close_err) == RD_ERR_NOT_FOUND);
    rd_viewer_stop(&viewer);
    rd_identity_destroy(&id);
    /* E um ID inválido nem chega a criar a conexão. */
    RD_CHECK(ctx, rd_viewer_start_relay("127.0.0.1", RELAY_TEST_PORT, "192.168.0.1", id, NULL, &vcb,
                                        &viewer) == RD_ERR_INVALID_ARG);
}

static const rd_test_case CASES[] = {
    { "relay_session",       test_relay_session },
    { "relay_offline",       test_relay_offline },
    { "relay_reconnect",     test_relay_reconnect },
    { "relay_server_stop",   test_relay_server_stop_mid_session },
    { "relay_server_down",   test_relay_server_down },
    { "loopback_session",    test_loopback_session },
    { "tiles_fallback",      test_loopback_tiles_fallback },
    { "rejected_connection", test_rejected_connection },
    { "untrusted_host",      test_untrusted_host },
    { "unattended_password", test_unattended_password },
    { "password_disabled",   test_password_when_disabled },
    { "monitor_switch",      test_monitor_switch },
    { "nothing_listening",   test_nothing_listening },
    { "port_in_use",         test_port_in_use },
};

const rd_test_case *rd_tests_session(size_t *count)
{
    *count = sizeof CASES / sizeof CASES[0];
    return CASES;
}
