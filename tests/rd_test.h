#ifndef RD_TEST_H
#define RD_TEST_H

/*
 * Framework de teste mínimo, sem dependências.
 *
 * As checagens precisam ser macros por um único motivo: capturar __FILE__,
 * __LINE__ e o texto da expressão (#expr) no ponto da chamada. A lógica real
 * fica numa função `static inline` com tipos checados; a macro é só uma
 * casca fina.
 */

#include <stdbool.h>
#include <stdio.h>

typedef struct rd_test_ctx {
    int failures;
} rd_test_ctx;

static inline bool rd_test_check(rd_test_ctx *ctx, bool ok, const char *expr,
                                 const char *file, int line)
{
    if (!ok) {
        ctx->failures++;
        fprintf(stderr, "    FALHOU %s:%d: %s\n", file, line, expr);
    }
    return ok;
}

/* CHECK continua o teste; REQUIRE aborta o teste atual (retorna da função). */
#define RD_CHECK(ctx, expr) rd_test_check((ctx), (expr), #expr, __FILE__, __LINE__)
#define RD_REQUIRE(ctx, expr) \
    do { if (!rd_test_check((ctx), (expr), #expr, __FILE__, __LINE__)) return; } while (0)

typedef void (*rd_test_fn)(rd_test_ctx *ctx);

typedef struct rd_test_case {
    const char *name;
    rd_test_fn fn;
} rd_test_case;

/* Cada arquivo de teste expõe sua tabela por estas funções (ver test_main.c). */
const rd_test_case *rd_tests_bytes(size_t *count);
const rd_test_case *rd_tests_arena(size_t *count);
const rd_test_case *rd_tests_ring(size_t *count);
const rd_test_case *rd_tests_misc(size_t *count);
const rd_test_case *rd_tests_proto(size_t *count);
const rd_test_case *rd_tests_tiles(size_t *count);
const rd_test_case *rd_tests_trust(size_t *count);
const rd_test_case *rd_tests_recent(size_t *count);
const rd_test_case *rd_tests_relay(size_t *count);
const rd_test_case *rd_tests_color(size_t *count);
const rd_test_case *rd_tests_crypto(size_t *count);    /* identidade + TLS */
const rd_test_case *rd_tests_server(size_t *count);    /* servidor de encontro sem a sessão */
#ifdef _WIN32
const rd_test_case *rd_tests_video(size_t *count);     /* captura + H.264: só Windows */
const rd_test_case *rd_tests_session(size_t *count);   /* integração: só Windows por ora */
#endif

#endif /* RD_TEST_H */
