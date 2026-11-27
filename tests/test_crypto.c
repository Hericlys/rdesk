/*
 * Identidade (geração, persistência com DPAPI) e TLS 1.3 com autenticação
 * mútua por 127.0.0.1. Rede/cripto já inicializadas em test_main.c.
 */
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "rd/crypto/identity.h"
#include "rd/crypto/password.h"
#include "rd/crypto/tls.h"
#include "rd/platform/fs.h"
#include "rd/platform/net.h"
#include "rd/platform/thread.h"
#include "rd_test.h"

enum { TLS_TEST_PORT = 47124, BULK_SIZE = 3 * 1024 * 1024 + 123 };

static void test_identity_generate(rd_test_ctx *ctx)
{
    rd_identity *a = NULL, *b = NULL;
    RD_REQUIRE(ctx, rd_identity_generate(&a) == RD_OK);
    RD_REQUIRE(ctx, rd_identity_generate(&b) == RD_OK);
    uint8_t fa[RD_FP_SIZE], fb[RD_FP_SIZE];
    rd_identity_fingerprint(a, fa);
    rd_identity_fingerprint(b, fb);
    RD_CHECK(ctx, memcmp(fa, fb, RD_FP_SIZE) != 0);   /* chaves aleatórias distintas */
    rd_identity_destroy(&a);
    rd_identity_destroy(&b);
    RD_CHECK(ctx, a == NULL && b == NULL);
}

static void temp_path(char *out, size_t cap, const char *name)
{
#ifdef _WIN32
    const char *tmp = getenv("TEMP");
    snprintf(out, cap, "%s\\%s", tmp ? tmp : ".", name);
#else
    const char *tmp = getenv("TMPDIR");
    snprintf(out, cap, "%s/%s", tmp ? tmp : "/tmp", name);
#endif
}

static void test_identity_persist(rd_test_ctx *ctx)
{
    char path[RD_PATH_MAX];
    temp_path(path, sizeof path, "rdesk_test_identity.bin");
    rd_fs_remove(path);

    rd_identity *first = NULL, *again = NULL;
    RD_REQUIRE(ctx, rd_identity_load_or_create(path, &first) == RD_OK);   /* cria */
    RD_REQUIRE(ctx, rd_identity_load_or_create(path, &again) == RD_OK);   /* carrega */
    uint8_t f1[RD_FP_SIZE], f2[RD_FP_SIZE];
    rd_identity_fingerprint(first, f1);
    rd_identity_fingerprint(again, f2);
    RD_CHECK(ctx, memcmp(f1, f2, RD_FP_SIZE) == 0);   /* mesma identidade entre execuções */
    rd_identity_destroy(&first);
    rd_identity_destroy(&again);

    /* Arquivo adulterado: erro explícito, e o arquivo NÃO é sobrescrito. */
    static const uint8_t junk[] = "isto nao e um blob DPAPI";
    RD_REQUIRE(ctx, rd_fs_write_file(path, junk, sizeof junk) == RD_OK);
    RD_CHECK(ctx, rd_identity_load_or_create(path, &again) == RD_ERR_CRYPTO);
    RD_CHECK(ctx, again == NULL);
    uint8_t *data = NULL;
    size_t len = 0;
    RD_CHECK(ctx, rd_fs_read_file(path, 1024, &data, &len) == RD_OK && len == sizeof junk);
    free(data);
    data = NULL;
    rd_fs_remove(path);
}

/* --- TLS: servidor de eco numa thread ------------------------------------ */

typedef struct echo_server {
    rd_socket *listener;
    const rd_identity *id;
    uint8_t peer_fp[RD_FP_SIZE];
    rd_err err;
} echo_server;

static int echo_thread(void *arg)
{
    echo_server *es = arg;
    rd_socket *s = NULL;
    rd_tls *t = NULL;
    es->err = rd_net_accept(es->listener, 5000, &s, NULL);
    if (es->err == RD_OK) {
        es->err = rd_tls_create(&s, es->id, RD_TLS_SERVER, &t);
    }
    if (es->err == RD_OK) {
        es->err = rd_tls_handshake(t, 5000);
    }
    if (es->err == RD_OK) {
        rd_tls_peer_fingerprint(t, es->peer_fp);
        /* Eco em blocos até o cliente fechar: sai com RD_ERR_CLOSED (esperado). */
        static uint8_t buf[64 * 1024];
        for (;;) {
            uint32_t n;
            uint8_t hdr[4];
            if ((es->err = rd_tls_recv_all(t, hdr, 4, 5000)) != RD_OK) {
                break;
            }
            n = (uint32_t)hdr[0] | (uint32_t)hdr[1] << 8 | (uint32_t)hdr[2] << 16 |
                (uint32_t)hdr[3] << 24;
            if (n > sizeof buf || (es->err = rd_tls_recv_all(t, buf, n, 5000)) != RD_OK ||
                (es->err = rd_tls_send_all(t, buf, n)) != RD_OK) {
                break;
            }
        }
    }
    rd_tls_close(&t);
    return 0;
}

typedef struct bulk_rx {
    rd_tls *t;
    uint8_t *data;
    size_t len;
    rd_err err;
} bulk_rx;

/* Recebe o eco numa thread separada ENQUANTO a principal envia: exercita o
 * caso real da sessão (um leitor + um escritor simultâneos). */
static int bulk_rx_thread(void *arg)
{
    bulk_rx *rx = arg;
    rx->err = rd_tls_recv_all(rx->t, rx->data, rx->len, 10000);
    return 0;
}

static void test_tls_loopback(rd_test_ctx *ctx)
{
    rd_identity *srv_id = NULL, *cli_id = NULL;
    RD_REQUIRE(ctx, rd_identity_generate(&srv_id) == RD_OK);
    RD_REQUIRE(ctx, rd_identity_generate(&cli_id) == RD_OK);

    echo_server es = { .id = srv_id };
    RD_REQUIRE(ctx, rd_net_listen(TLS_TEST_PORT, &es.listener) == RD_OK);
    rd_thread *srv = NULL;
    RD_REQUIRE(ctx, rd_thread_create(echo_thread, &es, &srv) == RD_OK);

    rd_socket *s = NULL;
    rd_tls *t = NULL;
    RD_CHECK(ctx, rd_net_connect("127.0.0.1", TLS_TEST_PORT, 3000, &s) == RD_OK);
    RD_CHECK(ctx, rd_tls_create(&s, cli_id, RD_TLS_CLIENT, &t) == RD_OK);
    RD_CHECK(ctx, s == NULL);   /* posse do socket passou para o TLS */
    if (RD_CHECK(ctx, t != NULL && rd_tls_handshake(t, 5000) == RD_OK)) {
        /* Cada lado enxerga exatamente a chave do outro. */
        uint8_t seen[RD_FP_SIZE], expect[RD_FP_SIZE];
        rd_tls_peer_fingerprint(t, seen);
        rd_identity_fingerprint(srv_id, expect);
        RD_CHECK(ctx, memcmp(seen, expect, RD_FP_SIZE) == 0);

        uint8_t *out = malloc(BULK_SIZE), *in = malloc(BULK_SIZE);
        RD_REQUIRE(ctx, out != NULL && in != NULL);
        for (size_t i = 0; i < BULK_SIZE; i++) {
            out[i] = (uint8_t)(i * 2654435761u >> 13);
        }
        bulk_rx rx = { .t = t, .data = in, .len = BULK_SIZE };
        rd_thread *rxt = NULL;
        RD_REQUIRE(ctx, rd_thread_create(bulk_rx_thread, &rx, &rxt) == RD_OK);
        for (size_t off = 0; off < BULK_SIZE;) {
            size_t n = BULK_SIZE - off < 60000 ? BULK_SIZE - off : 60000;
            uint8_t hdr[4] = { (uint8_t)n, (uint8_t)(n >> 8), (uint8_t)(n >> 16), 0 };
            if (!RD_CHECK(ctx, rd_tls_send_all(t, hdr, 4) == RD_OK &&
                               rd_tls_send_all(t, out + off, n) == RD_OK)) {
                break;
            }
            off += n;
        }
        rd_thread_join(&rxt, NULL);
        RD_CHECK(ctx, rx.err == RD_OK);
        RD_CHECK(ctx, memcmp(in, out, BULK_SIZE) == 0);
        free(out);
        free(in);
    }
    rd_tls_close(&t);   /* o servidor recebe close_notify e sai */
    rd_thread_join(&srv, NULL);
    RD_CHECK(ctx, es.err == RD_ERR_CLOSED);

    uint8_t seen[RD_FP_SIZE], expect[RD_FP_SIZE];
    memcpy(seen, es.peer_fp, RD_FP_SIZE);
    rd_identity_fingerprint(cli_id, expect);
    RD_CHECK(ctx, memcmp(seen, expect, RD_FP_SIZE) == 0);   /* autenticação mútua */

    rd_net_close(&es.listener);
    rd_identity_destroy(&srv_id);
    rd_identity_destroy(&cli_id);
}

/* Um cliente que fala texto puro (ex.: RDesk M1) não passa do handshake. */
static void test_tls_rejects_plaintext(rd_test_ctx *ctx)
{
    rd_identity *srv_id = NULL;
    RD_REQUIRE(ctx, rd_identity_generate(&srv_id) == RD_OK);
    echo_server es = { .id = srv_id };
    RD_REQUIRE(ctx, rd_net_listen(TLS_TEST_PORT, &es.listener) == RD_OK);
    rd_thread *srv = NULL;
    RD_REQUIRE(ctx, rd_thread_create(echo_thread, &es, &srv) == RD_OK);

    rd_socket *s = NULL;
    if (RD_CHECK(ctx, rd_net_connect("127.0.0.1", TLS_TEST_PORT, 3000, &s) == RD_OK)) {
        static const char junk[] = "HELLO FROM AN OLD CLIENT, NOT TLS AT ALL..........";
        rd_net_send_all(s, junk, sizeof junk);
    }
    rd_thread_join(&srv, NULL);
    RD_CHECK(ctx, es.err == RD_ERR_CRYPTO);
    rd_net_close(&s);
    rd_net_close(&es.listener);
    rd_identity_destroy(&srv_id);
}

static void test_password_hash(rd_test_ctx *ctx)
{
    rd_password_record a, b;
    RD_REQUIRE(ctx, rd_password_record_make("correct horse", 2000, &a) == RD_OK);
    RD_REQUIRE(ctx, rd_password_record_make("correct horse", 2000, &b) == RD_OK);
    RD_CHECK(ctx, rd_password_verify(&a, "correct horse"));
    RD_CHECK(ctx, !rd_password_verify(&a, "correct horsE"));
    RD_CHECK(ctx, !rd_password_verify(&a, ""));
    /* Mesma senha, sal diferente => hash diferente (tabelas prontas não servem). */
    RD_CHECK(ctx, memcmp(a.salt, b.salt, RD_PW_SALT_SIZE) != 0);
    RD_CHECK(ctx, memcmp(a.hash, b.hash, RD_PW_HASH_SIZE) != 0);
    /* Iterações absurdas (arquivo adulterado) são recusadas. */
    rd_password_record bad = a;
    bad.iterations = 1;
    RD_CHECK(ctx, !rd_password_verify(&bad, "correct horse"));
    RD_CHECK(ctx, rd_password_record_make("x", 10, &bad) == RD_ERR_INVALID_ARG);

    /* Custo real (produção): mede para documentar. */
    uint64_t t0 = rd_time_ms();
    RD_CHECK(ctx, rd_password_record_make("correct horse", RD_PW_ITERATIONS, &b) == RD_OK);
    printf("      PBKDF2 %u iterações: %llu ms\n", (unsigned)RD_PW_ITERATIONS,
           (unsigned long long)(rd_time_ms() - t0));
}

static void test_unattended_storage(rd_test_ctx *ctx)
{
    char path[RD_PATH_MAX];
    temp_path(path, sizeof path, "rdesk_test_unattended.bin");
    rd_fs_remove(path);
    bool enabled = true;
    rd_password_record rec, back;
    RD_CHECK(ctx, rd_unattended_load(path, &enabled, &back) == RD_ERR_NOT_FOUND);
    RD_CHECK(ctx, !enabled);   /* padrão: desligado */

    RD_REQUIRE(ctx, rd_password_record_make("minha senha", 2000, &rec) == RD_OK);
    RD_REQUIRE(ctx, rd_unattended_save(path, true, &rec) == RD_OK);
    RD_REQUIRE(ctx, rd_unattended_load(path, &enabled, &back) == RD_OK);
    RD_CHECK(ctx, enabled && rd_password_verify(&back, "minha senha"));
    RD_REQUIRE(ctx, rd_unattended_save(path, false, &rec) == RD_OK);
    RD_CHECK(ctx, rd_unattended_load(path, &enabled, &back) == RD_OK && !enabled);

    /* O arquivo não contém a senha em texto (nem o hash em claro: DPAPI). */
    uint8_t *data = NULL;
    size_t len = 0;
    RD_REQUIRE(ctx, rd_fs_read_file(path, 4096, &data, &len) == RD_OK);
    bool leaked = false;
    for (size_t i = 0; i + 5 <= len && !leaked; i++) {
        leaked = memcmp(data + i, "minha", 5) == 0;
    }
    RD_CHECK(ctx, !leaked);
    free(data);
    data = NULL;

    static const uint8_t junk[] = "lixo";
    RD_REQUIRE(ctx, rd_fs_write_file(path, junk, sizeof junk) == RD_OK);
    RD_CHECK(ctx, rd_unattended_load(path, &enabled, &back) == RD_ERR_CRYPTO && !enabled);
    rd_fs_remove(path);
}

static const rd_test_case CASES[] = {
    { "password_hash",         test_password_hash },
    { "unattended_storage",    test_unattended_storage },
    { "identity_generate",     test_identity_generate },
    { "identity_persist",      test_identity_persist },
    { "tls_loopback",          test_tls_loopback },
    { "tls_rejects_plaintext", test_tls_rejects_plaintext },
};

const rd_test_case *rd_tests_crypto(size_t *count)
{
    *count = sizeof CASES / sizeof CASES[0];
    return CASES;
}
