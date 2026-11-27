#include <string.h>

#include "rd/proto/relay.h"
#include "rd_test.h"

static void test_id_normalize(rd_test_ctx *ctx)
{
    char id[RD_ID_STR_SIZE];
    RD_CHECK(ctx, rd_id_normalize("93PB-6EYG-5DVC-MXZR", id) && strcmp(id, "93PB-6EYG-5DVC-MXZR") == 0);
    /* Como a pessoa digita de verdade: minúsculas, sem hífen, com espaços. */
    RD_CHECK(ctx, rd_id_normalize("93pb6eyg 5dvc mxzr", id) && strcmp(id, "93PB-6EYG-5DVC-MXZR") == 0);
    /* O -> 0 e I/L -> 1 (letras que não existem no alfabeto). */
    RD_CHECK(ctx, rd_id_normalize("OOOO-IIII-LLLL-0000", id) && strcmp(id, "0000-1111-1111-0000") == 0);
    /* Não são IDs: IP, nome curto, U (não existe), tamanho errado. */
    RD_CHECK(ctx, !rd_id_normalize("192.168.1.68", id));
    RD_CHECK(ctx, !rd_id_normalize("notebook-sala", id));
    RD_CHECK(ctx, !rd_id_normalize("UUUU-0000-0000-0000", id));
    RD_CHECK(ctx, !rd_id_normalize("93PB-6EYG-5DVC-MXZ", id));
    RD_CHECK(ctx, !rd_id_normalize("93PB-6EYG-5DVC-MXZRA", id));
    RD_CHECK(ctx, !rd_id_normalize("", id));
}

static void test_preamble(rd_test_ctx *ctx)
{
    uint8_t p[RD_RELAY_PREAMBLE_SIZE];
    rd_relay_kind k;
    rd_relay_write_preamble(RD_RELAY_KIND_ACCEPT, p);
    RD_CHECK(ctx, memcmp(p, "RDRL", 4) == 0 && p[4] == RD_RELAY_VERSION && p[5] == 3);
    RD_CHECK(ctx, rd_relay_read_preamble(p, &k) == RD_OK && k == RD_RELAY_KIND_ACCEPT);
    p[5] = 9;   /* tipo desconhecido */
    RD_CHECK(ctx, rd_relay_read_preamble(p, &k) == RD_ERR_PROTOCOL);
    p[5] = 1;
    p[4] = 2;   /* versão futura */
    RD_CHECK(ctx, rd_relay_read_preamble(p, &k) == RD_ERR_PROTOCOL);
    /* Uma conexão TLS direta (byte 0x16) ou HTTP não passam por engano. */
    RD_CHECK(ctx, rd_relay_read_preamble((const uint8_t *)"GET / ", &k) == RD_ERR_PROTOCOL);
}

static void test_connect(rd_test_ctx *ctx)
{
    uint8_t m[RD_RELAY_CONNECT_SIZE];
    RD_REQUIRE(ctx, rd_relay_write_connect("AAAA-BBBB-CCCC-DDDD", m) == RD_OK);
    rd_relay_kind k;
    char id[RD_ID_STR_SIZE];
    RD_CHECK(ctx, rd_relay_read_preamble(m, &k) == RD_OK && k == RD_RELAY_KIND_CONNECT);
    RD_CHECK(ctx, rd_relay_read_id(m + RD_RELAY_PREAMBLE_SIZE, id) == RD_OK);
    RD_CHECK(ctx, strcmp(id, "AAAA-BBBB-CCCC-DDDD") == 0);
    /* Da rede só aceita a forma canônica exata. */
    RD_CHECK(ctx, rd_relay_read_id((const uint8_t *)"aaaa-bbbb-cccc-dddd", id) == RD_ERR_PROTOCOL);
    RD_CHECK(ctx, rd_relay_read_id((const uint8_t *)"AAAA-BBBB-CCCC-DDD\0", id) == RD_ERR_PROTOCOL);
    RD_CHECK(ctx, rd_relay_write_connect("aaaa-bbbb-cccc-dddd", m) == RD_ERR_INVALID_ARG);
    RD_CHECK(ctx, rd_relay_write_connect("1.2.3.4", m) == RD_ERR_INVALID_ARG);
}

static void test_ctrl_messages(rd_test_ctx *ctx)
{
    uint8_t payload[RD_RELAY_CTRL_MAX], msg[RD_RELAY_CTRL_HEADER + RD_RELAY_CTRL_MAX];
    uint8_t token[RD_RELAY_TOKEN_SIZE], tok2[RD_RELAY_TOKEN_SIZE];
    for (size_t i = 0; i < sizeof token; i++) {
        token[i] = (uint8_t)(i * 17 + 3);
    }
    size_t plen = 0, mlen = 0, len = 0;
    uint8_t type = 0;
    char addr[RD_RELAY_ADDR_MAX], id[RD_ID_STR_SIZE];

    RD_REQUIRE(ctx, rd_relay_pack_incoming(token, "203.0.113.5:51000", payload, sizeof payload, &plen) == RD_OK);
    RD_REQUIRE(ctx, rd_relay_write_ctrl(RD_RELAY_MSG_INCOMING, payload, plen, msg, sizeof msg, &mlen) == RD_OK);
    RD_CHECK(ctx, rd_relay_read_ctrl_header(msg, &type, &len) == RD_OK);
    RD_CHECK(ctx, type == RD_RELAY_MSG_INCOMING && len == plen && mlen == RD_RELAY_CTRL_HEADER + plen);
    RD_CHECK(ctx, rd_relay_unpack_incoming(msg + RD_RELAY_CTRL_HEADER, len, tok2, addr) == RD_OK);
    RD_CHECK(ctx, memcmp(token, tok2, sizeof token) == 0 && strcmp(addr, "203.0.113.5:51000") == 0);
    /* Byte a mais ou a menos: rejeitado (tamanho exato). */
    RD_CHECK(ctx, rd_relay_unpack_incoming(payload, plen + 1, tok2, addr) == RD_ERR_PROTOCOL);
    RD_CHECK(ctx, rd_relay_unpack_incoming(payload, plen - 1, tok2, addr) == RD_ERR_PROTOCOL);

    RD_REQUIRE(ctx, rd_relay_pack_registered("AAAA-BBBB-CCCC-DDDD", "1.2.3.4:5", payload, sizeof payload,
                                             &plen) == RD_OK);
    RD_CHECK(ctx, rd_relay_unpack_registered(payload, plen, id, addr) == RD_OK);
    RD_CHECK(ctx, strcmp(id, "AAAA-BBBB-CCCC-DDDD") == 0 && strcmp(addr, "1.2.3.4:5") == 0);
    payload[RD_RELAY_ID_LEN + 1] = '\n';   /* caractere de controle no endereço */
    RD_CHECK(ctx, rd_relay_unpack_registered(payload, plen, id, addr) == RD_ERR_PROTOCOL);

    /* Tamanho anunciado absurdo no cabeçalho. */
    uint8_t bad[RD_RELAY_CTRL_HEADER] = { RD_RELAY_MSG_PING, 0xFF, 0xFF };
    RD_CHECK(ctx, rd_relay_read_ctrl_header(bad, &type, &len) == RD_ERR_PROTOCOL);
    RD_CHECK(ctx, rd_relay_write_ctrl(RD_RELAY_MSG_PING, NULL, 0, msg, sizeof msg, &mlen) == RD_OK &&
                  mlen == RD_RELAY_CTRL_HEADER);
}

static const rd_test_case CASES[] = {
    { "id_normalize",  test_id_normalize },
    { "preamble",      test_preamble },
    { "connect",       test_connect },
    { "ctrl_messages", test_ctrl_messages },
};

const rd_test_case *rd_tests_relay(size_t *count)
{
    *count = sizeof CASES / sizeof CASES[0];
    return CASES;
}
