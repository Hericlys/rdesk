#include <stdio.h>
#include <string.h>

#include "rd/history/recent.h"
#include "rd_test.h"

static const char ID_A[] = "AAAA-BBBB-CCCC-DDDD";

static void test_touch_order(rd_test_ctx *ctx)
{
    rd_recent_list l;
    rd_recent_init(&l);
    RD_CHECK(ctx, rd_recent_touch(&l, "10.0.0.1", ID_A, 100) == RD_OK);
    RD_CHECK(ctx, rd_recent_touch(&l, "10.0.0.2", NULL, 200) == RD_OK);
    RD_CHECK(ctx, l.count == 2);
    RD_CHECK(ctx, strcmp(l.e[0].host, "10.0.0.2") == 0);   /* mais recente no topo */

    /* Conectar de novo: volta ao topo, sem duplicar, e mantém apelido e ID. */
    RD_CHECK(ctx, rd_recent_set_label(&l, 1, "Escritório") == RD_OK);
    RD_CHECK(ctx, rd_recent_touch(&l, "10.0.0.1", "", 300) == RD_OK);
    RD_CHECK(ctx, l.count == 2);
    RD_CHECK(ctx, strcmp(l.e[0].host, "10.0.0.1") == 0);
    RD_CHECK(ctx, strcmp(l.e[0].label, "Escritório") == 0);
    RD_CHECK(ctx, strcmp(l.e[0].id, ID_A) == 0);
    RD_CHECK(ctx, l.e[0].last_used == 300);

    /* Nome de PC: maiúsculas não criam outra entrada. */
    RD_CHECK(ctx, rd_recent_touch(&l, "PC-SALA", NULL, 400) == RD_OK);
    RD_CHECK(ctx, rd_recent_touch(&l, "pc-sala", NULL, 500) == RD_OK);
    RD_CHECK(ctx, l.count == 3);
}

static void test_limit(rd_test_ctx *ctx)
{
    rd_recent_list l;
    rd_recent_init(&l);
    char host[32];
    for (int i = 0; i < RD_RECENT_MAX + 5; i++) {
        snprintf(host, sizeof host, "10.0.1.%d", i);
        RD_CHECK(ctx, rd_recent_touch(&l, host, NULL, i) == RD_OK);
    }
    RD_CHECK(ctx, l.count == RD_RECENT_MAX);
    RD_CHECK(ctx, strcmp(l.e[0].host, "10.0.1.24") == 0);                   /* a última conectada */
    RD_CHECK(ctx, strcmp(l.e[RD_RECENT_MAX - 1].host, "10.0.1.5") == 0);    /* as 5 mais antigas saíram */

    RD_CHECK(ctx, rd_recent_remove(&l, 0) == RD_OK);
    RD_CHECK(ctx, l.count == RD_RECENT_MAX - 1);
    RD_CHECK(ctx, strcmp(l.e[0].host, "10.0.1.23") == 0);
    RD_CHECK(ctx, rd_recent_remove(&l, RD_RECENT_MAX) == RD_ERR_INVALID_ARG);
}

static void test_reject_bad_fields(rd_test_ctx *ctx)
{
    rd_recent_list l;
    rd_recent_init(&l);
    char longhost[RD_RECENT_HOST_MAX + 1];
    memset(longhost, 'a', sizeof longhost - 1);
    longhost[sizeof longhost - 1] = '\0';
    /* TAB/quebra de linha corromperiam o arquivo. */
    RD_CHECK(ctx, rd_recent_touch(&l, "", NULL, 1) == RD_ERR_INVALID_ARG);
    RD_CHECK(ctx, rd_recent_touch(&l, "1.2.3.4\tx", NULL, 1) == RD_ERR_INVALID_ARG);
    RD_CHECK(ctx, rd_recent_touch(&l, "1.2.3.4\n", NULL, 1) == RD_ERR_INVALID_ARG);
    RD_CHECK(ctx, rd_recent_touch(&l, longhost, NULL, 1) == RD_ERR_INVALID_ARG);
    RD_CHECK(ctx, rd_recent_touch(&l, "1.2.3.4", NULL, -1) == RD_ERR_INVALID_ARG);
    RD_CHECK(ctx, l.count == 0);
    RD_CHECK(ctx, rd_recent_touch(&l, "1.2.3.4", NULL, 1) == RD_OK);
    RD_CHECK(ctx, rd_recent_set_label(&l, 0, "a\nb") == RD_ERR_INVALID_ARG);
    RD_CHECK(ctx, rd_recent_set_label(&l, 1, "ok") == RD_ERR_INVALID_ARG);
}

static void test_roundtrip(rd_test_ctx *ctx)
{
    rd_recent_list a, b;
    rd_recent_init(&a);
    RD_CHECK(ctx, rd_recent_touch(&a, "192.168.1.68", ID_A, 1764200000) == RD_OK);
    RD_CHECK(ctx, rd_recent_touch(&a, "notebook", NULL, 1764300000) == RD_OK);
    RD_CHECK(ctx, rd_recent_set_label(&a, 1, "PC da mãe") == RD_OK);

    char text[RD_RECENT_MAX_FILE];
    size_t len = 0;
    RD_REQUIRE(ctx, rd_recent_serialize(&a, text, sizeof text, &len) == RD_OK);
    RD_CHECK(ctx, len == strlen(text));
    RD_CHECK(ctx, rd_recent_parse(&b, text, len) == RD_OK);
    RD_CHECK(ctx, b.count == 2);
    RD_CHECK(ctx, memcmp(&a.e[0], &b.e[0], sizeof a.e[0]) == 0);
    RD_CHECK(ctx, memcmp(&a.e[1], &b.e[1], sizeof a.e[1]) == 0);

    /* Buffer pequeno: erro, nunca linha pela metade. */
    char small[30];
    RD_CHECK(ctx, rd_recent_serialize(&a, small, sizeof small, &len) == RD_ERR_OVERFLOW);
}

static void test_malformed(rd_test_ctx *ctx)
{
    static const char text[] =
        "r1\t10.0.0.1\t\t100\t\r\n"           /* válida (CRLF, sem ID nem apelido) */
        "r2\t10.0.0.2\t\t100\t\n"             /* versão desconhecida */
        "r1\t10.0.0.3\t\t-5\t\n"              /* tempo negativo */
        "r1\t10.0.0.4\t\t100\n"               /* faltou um campo */
        "r1\t10.0.0.5\t\t100\tx\ty\n"         /* campo a mais */
        "r1\t\t\t100\t\n"                     /* endereço vazio */
        "r1\t10.0.0.1\t\t200\tdup\n"          /* repetida: fica a primeira */
        "lixo\n\n"
        "r1\t10.0.0.6\tAAAA-BBBB-CCCC-DDDD\t300\tCasa";   /* sem '\n' final: válida */
    rd_recent_list l;
    RD_CHECK(ctx, rd_recent_parse(&l, text, sizeof text - 1) == RD_OK);
    RD_CHECK(ctx, l.count == 2);
    RD_CHECK(ctx, strcmp(l.e[0].host, "10.0.0.1") == 0 && l.e[0].last_used == 100);
    RD_CHECK(ctx, strcmp(l.e[1].label, "Casa") == 0);
    RD_CHECK(ctx, rd_recent_parse(&l, NULL, 0) == RD_OK && l.count == 0);
}

static const rd_test_case CASES[] = {
    { "touch_order",      test_touch_order },
    { "limit",            test_limit },
    { "reject_bad_fields", test_reject_bad_fields },
    { "roundtrip",        test_roundtrip },
    { "malformed",        test_malformed },
};

const rd_test_case *rd_tests_recent(size_t *count)
{
    *count = sizeof CASES / sizeof CASES[0];
    return CASES;
}
