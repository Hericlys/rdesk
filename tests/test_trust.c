#include <stdlib.h>
#include <string.h>

#include "rd/trust/known_hosts.h"
#include "rd_test.h"

static void fill(uint8_t fp[RD_FP_SIZE], uint8_t v)
{
    memset(fp, v, RD_FP_SIZE);
}

static void test_id_format(rd_test_ctx *ctx)
{
    uint8_t fp[RD_FP_SIZE];
    char id[RD_ID_STR_SIZE];

    fill(fp, 0x00);
    rd_fp_to_id(fp, id);
    RD_CHECK(ctx, strcmp(id, "0000-0000-0000-0000") == 0);

    fill(fp, 0xFF);
    rd_fp_to_id(fp, id);
    RD_CHECK(ctx, strcmp(id, "ZZZZ-ZZZZ-ZZZZ-ZZZZ") == 0);

    /* bits 00001000 01000010 0000...: grupos de 5 = 00001 00001 00001 00000 -> "1110" */
    fill(fp, 0x00);
    fp[0] = 0x08;
    fp[1] = 0x42;
    rd_fp_to_id(fp, id);
    RD_CHECK(ctx, strncmp(id, "1110", 4) == 0);
    RD_CHECK(ctx, strlen(id) == RD_ID_STR_SIZE - 1);
}

static void test_states(rd_test_ctx *ctx)
{
    rd_known_hosts *kh = NULL;
    RD_REQUIRE(ctx, rd_known_hosts_create(&kh) == RD_OK);
    uint8_t a[RD_FP_SIZE], b[RD_FP_SIZE];
    fill(a, 0xAA);
    fill(b, 0xBB);

    RD_CHECK(ctx, rd_known_hosts_check(kh, "10.0.0.5", a) == RD_TRUST_NEW);
    RD_CHECK(ctx, rd_known_hosts_trust(kh, "10.0.0.5", a) == RD_OK);
    RD_CHECK(ctx, rd_known_hosts_check(kh, "10.0.0.5", a) == RD_TRUST_KNOWN);
    /* IP mudou (DHCP), chave igual: continua confiável. */
    RD_CHECK(ctx, rd_known_hosts_check(kh, "10.0.0.9", a) == RD_TRUST_KNOWN);
    /* Mesmo IP, outra chave: alerta. */
    RD_CHECK(ctx, rd_known_hosts_check(kh, "10.0.0.5", b) == RD_TRUST_CHANGED);

    /* Usuário aceita a troca: a chave antiga sai desse endereço. */
    RD_CHECK(ctx, rd_known_hosts_trust(kh, "10.0.0.5", b) == RD_OK);
    RD_CHECK(ctx, rd_known_hosts_count(kh) == 1);
    RD_CHECK(ctx, rd_known_hosts_check(kh, "10.0.0.5", a) == RD_TRUST_CHANGED);

    /* Endereço com espaço/quebra de linha não pode entrar no arquivo. */
    RD_CHECK(ctx, rd_known_hosts_trust(kh, "1.2.3.4\nffff", a) == RD_ERR_INVALID_ARG);
    RD_CHECK(ctx, rd_known_hosts_trust(kh, "", a) == RD_ERR_INVALID_ARG);
    rd_known_hosts_destroy(&kh);
    RD_CHECK(ctx, kh == NULL);
}

static void test_roundtrip(rd_test_ctx *ctx)
{
    rd_known_hosts *kh = NULL, *back = NULL;
    RD_REQUIRE(ctx, rd_known_hosts_create(&kh) == RD_OK);
    RD_REQUIRE(ctx, rd_known_hosts_create(&back) == RD_OK);
    uint8_t a[RD_FP_SIZE], b[RD_FP_SIZE];
    fill(a, 0x12);
    fill(b, 0xEF);
    rd_known_hosts_trust(kh, "192.168.1.20", a);
    rd_known_hosts_trust(kh, "pc-sala", b);

    char *text = NULL;
    size_t len = 0;
    RD_REQUIRE(ctx, rd_known_hosts_serialize(kh, &text, &len) == RD_OK);
    RD_CHECK(ctx, strlen(text) == len);
    RD_CHECK(ctx, rd_known_hosts_parse(back, text, len) == RD_OK);
    RD_CHECK(ctx, rd_known_hosts_count(back) == 2);
    RD_CHECK(ctx, rd_known_hosts_check(back, "pc-sala", b) == RD_TRUST_KNOWN);
    RD_CHECK(ctx, rd_known_hosts_check(back, "192.168.1.20", a) == RD_TRUST_KNOWN);
    free(text);
    text = NULL;
    rd_known_hosts_destroy(&kh);
    rd_known_hosts_destroy(&back);
}

static void test_malformed_lines(rd_test_ctx *ctx)
{
    rd_known_hosts *kh = NULL;
    RD_REQUIRE(ctx, rd_known_hosts_create(&kh) == RD_OK);
    static const char text[] =
        "# comentario\r\n"
        "nao-e-hex 1.2.3.4\n"
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 1.2.3.4\n" /* 63 hex */
        "zzaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 1.2.3.4\n"
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA 10.0.0.1\r\n"
        "\n";
    RD_CHECK(ctx, rd_known_hosts_parse(kh, text, sizeof text - 1) == RD_OK);
    RD_CHECK(ctx, rd_known_hosts_count(kh) == 1);   /* só a última linha é válida */
    uint8_t a[RD_FP_SIZE];
    fill(a, 0xAA);
    RD_CHECK(ctx, rd_known_hosts_check(kh, "10.0.0.1", a) == RD_TRUST_KNOWN);
    rd_known_hosts_destroy(&kh);
}

static const rd_test_case CASES[] = {
    { "id_format",       test_id_format },
    { "states",          test_states },
    { "roundtrip",       test_roundtrip },
    { "malformed_lines", test_malformed_lines },
};

const rd_test_case *rd_tests_trust(size_t *count)
{
    *count = sizeof CASES / sizeof CASES[0];
    return CASES;
}
