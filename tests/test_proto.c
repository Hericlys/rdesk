#include <stdint.h>
#include <string.h>

#include "rd/proto/proto.h"
#include "rd_test.h"

static void test_header_roundtrip_and_limits(rd_test_ctx *ctx)
{
    uint8_t raw[RD_PROTO_HEADER_SIZE];
    rd_msg_header in = { RD_PROTO_VERSION, RD_CH_INPUT, RD_MSG_KEY, 5 }, out;
    rd_proto_header_encode(&in, raw);
    RD_REQUIRE(ctx, rd_proto_header_decode(raw, &out) == RD_OK);
    RD_CHECK(ctx, out.channel == RD_CH_INPUT && out.type == RD_MSG_KEY && out.length == 5);

    raw[0] = 99;   /* versão desconhecida */
    RD_CHECK(ctx, rd_proto_header_decode(raw, &out) == RD_ERR_PROTOCOL);

    in.length = RD_PROTO_MAX_PAYLOAD + 1u;   /* tamanho absurdo: rejeitado antes de alocar */
    rd_proto_header_encode(&in, raw);
    RD_CHECK(ctx, rd_proto_header_decode(raw, &out) == RD_ERR_PROTOCOL);
}

static void test_hello_roundtrip_and_bad_magic(rd_test_ctx *ctx)
{
    uint8_t buf[64];
    size_t len = 0;
    rd_msg_hello h = { RD_PROTO_VERSION, RD_ROLE_VIEWER, RD_CAP_INPUT_KEY | RD_CAP_VIDEO_TILES }, out;
    RD_REQUIRE(ctx, rd_proto_write_hello(&h, buf, sizeof buf, &len) == RD_OK);
    RD_REQUIRE(ctx, len == RD_PROTO_HEADER_SIZE + 15);

    const uint8_t *payload = buf + RD_PROTO_HEADER_SIZE;
    RD_REQUIRE(ctx, rd_proto_read_hello(payload, len - RD_PROTO_HEADER_SIZE, &out) == RD_OK);
    RD_CHECK(ctx, out.role == RD_ROLE_VIEWER && out.caps == h.caps);

    RD_CHECK(ctx, rd_proto_read_hello(payload, len - RD_PROTO_HEADER_SIZE - 1, &out) == RD_ERR_PROTOCOL);
    buf[RD_PROTO_HEADER_SIZE] ^= 0xFF;   /* corrompe o magic */
    RD_CHECK(ctx, rd_proto_read_hello(payload, len - RD_PROTO_HEADER_SIZE, &out) == RD_ERR_PROTOCOL);

    RD_CHECK(ctx, rd_proto_write_hello(&h, buf, 10, &len) == RD_ERR_FULL);   /* buffer pequeno */
}

static void test_input_messages(rd_test_ctx *ctx)
{
    uint8_t buf[32];
    size_t len = 0;
    rd_msg_mouse m = { 1919, 1079, RD_MOUSE_WHEEL, -240 }, mo;
    RD_REQUIRE(ctx, rd_proto_write_mouse(&m, buf, sizeof buf, &len) == RD_OK);
    RD_REQUIRE(ctx, rd_proto_read_mouse(buf + 8, len - 8, &mo) == RD_OK);
    RD_CHECK(ctx, mo.x == 1919 && mo.y == 1079 && mo.action == RD_MOUSE_WHEEL && mo.wheel == -240);

    buf[8 + 4] = RD_MOUSE_ACTION_COUNT_;   /* ação inválida */
    RD_CHECK(ctx, rd_proto_read_mouse(buf + 8, len - 8, &mo) == RD_ERR_PROTOCOL);

    rd_msg_key k = { 0x1E, 'A', RD_KEY_FLAG_DOWN | RD_KEY_FLAG_EXTENDED }, ko;
    RD_REQUIRE(ctx, rd_proto_write_key(&k, buf, sizeof buf, &len) == RD_OK);
    RD_REQUIRE(ctx, rd_proto_read_key(buf + 8, len - 8, &ko) == RD_OK);
    RD_CHECK(ctx, ko.scan == 0x1E && ko.vk == 'A' && ko.flags == k.flags);
    buf[8 + 4] = 0x80;   /* flag desconhecida */
    RD_CHECK(ctx, rd_proto_read_key(buf + 8, len - 8, &ko) == RD_ERR_PROTOCOL);
}

static void test_frame_roundtrip(rd_test_ctx *ctx)
{
    uint8_t msg[512];
    rd_frame_builder b;
    RD_REQUIRE(ctx, rd_proto_frame_begin(&b, msg, sizeof msg, 42) == RD_OK);

    rd_rect r1 = { 0, 0, 2, 2 };            /* 16 bytes raw */
    uint8_t *d = rd_proto_frame_tile_reserve(&b, r1, rd_rect_bytes(r1));
    RD_REQUIRE(ctx, d != NULL);
    memset(d, 0x11, 16);
    RD_REQUIRE(ctx, rd_proto_frame_tile_commit(&b, RD_TILE_RAW, 16) == RD_OK);

    rd_rect r2 = { 64, 0, 4, 4 };           /* 64 bytes raw, "comprimido" em 7 */
    d = rd_proto_frame_tile_reserve(&b, r2, rd_rect_bytes(r2));
    RD_REQUIRE(ctx, d != NULL);
    memset(d, 0x22, 7);
    RD_REQUIRE(ctx, rd_proto_frame_tile_commit(&b, RD_TILE_XPRESS, 7) == RD_OK);

    size_t len = 0;
    RD_REQUIRE(ctx, rd_proto_frame_end(&b, &len) == RD_OK);

    rd_msg_header hdr;
    RD_REQUIRE(ctx, rd_proto_header_decode(msg, &hdr) == RD_OK);
    RD_CHECK(ctx, hdr.type == RD_MSG_VIDEO_FRAME && hdr.length == len - RD_PROTO_HEADER_SIZE);

    rd_reader r = rd_reader_init(msg + RD_PROTO_HEADER_SIZE, hdr.length);
    uint32_t id = 0;
    uint16_t count = 0;
    RD_REQUIRE(ctx, rd_proto_frame_read_begin(&r, &id, &count) == RD_OK);
    RD_CHECK(ctx, id == 42 && count == 2);

    rd_tile_view t;
    RD_REQUIRE(ctx, rd_proto_frame_read_tile(&r, 100, 100, &t) == RD_OK);
    RD_CHECK(ctx, t.encoding == RD_TILE_RAW && t.size == 16 && t.data[15] == 0x11);
    RD_REQUIRE(ctx, rd_proto_frame_read_tile(&r, 100, 100, &t) == RD_OK);
    RD_CHECK(ctx, t.rect.x == 64 && t.encoding == RD_TILE_XPRESS && t.size == 7);
    RD_CHECK(ctx, r.pos == r.len);
}

static void test_frame_rejects_hostile_tiles(rd_test_ctx *ctx)
{
    uint8_t msg[256];
    rd_frame_builder b;
    rd_proto_frame_begin(&b, msg, sizeof msg, 1);
    rd_rect r = { 60, 60, 8, 8 };           /* termina em 68: fora de uma tela 64x64 */
    uint8_t *d = rd_proto_frame_tile_reserve(&b, r, 8);
    RD_REQUIRE(ctx, d != NULL);
    memset(d, 0, 8);
    rd_proto_frame_tile_commit(&b, RD_TILE_XPRESS, 8);
    size_t len = 0;
    RD_REQUIRE(ctx, rd_proto_frame_end(&b, &len) == RD_OK);

    rd_reader rd = rd_reader_init(msg + 8, len - 8);
    uint32_t id;
    uint16_t count;
    rd_proto_frame_read_begin(&rd, &id, &count);
    rd_tile_view t;
    RD_CHECK(ctx, rd_proto_frame_read_tile(&rd, 64, 64, &t) == RD_ERR_PROTOCOL);   /* fora da tela */

    rd = rd_reader_init(msg + 8, len - 8);
    rd_proto_frame_read_begin(&rd, &id, &count);
    RD_CHECK(ctx, rd_proto_frame_read_tile(&rd, 128, 128, &t) == RD_OK);           /* cabe em 128x128 */

    /* Mensagem truncada: o size declarado passa do fim do buffer. */
    rd = rd_reader_init(msg + 8, len - 8 - 1);
    rd_proto_frame_read_begin(&rd, &id, &count);
    RD_CHECK(ctx, rd_proto_frame_read_tile(&rd, 128, 128, &t) == RD_ERR_PROTOCOL);
}

static void test_h264_message(rd_test_ctx *ctx)
{
    uint8_t buf[64];
    static const uint8_t bits[] = { 0, 0, 0, 1, 0x67, 0x42, 0xAA };
    memcpy(buf + RD_PROTO_H264_PREFIX, bits, sizeof bits);   /* o encoder escreve aqui */
    RD_REQUIRE(ctx, rd_proto_h264_prefix(buf, sizeof buf, 77, true, sizeof bits) == RD_OK);

    rd_msg_header h;
    RD_REQUIRE(ctx, rd_proto_header_decode(buf, &h) == RD_OK);
    RD_CHECK(ctx, h.type == RD_MSG_VIDEO_H264 && h.length == 5 + sizeof bits);

    uint32_t id = 0;
    bool key = false;
    const uint8_t *data = NULL;
    size_t len = 0;
    RD_CHECK(ctx, rd_proto_read_h264(buf + RD_PROTO_HEADER_SIZE, h.length, &id, &key, &data, &len) == RD_OK);
    RD_CHECK(ctx, id == 77 && key && len == sizeof bits && memcmp(data, bits, len) == 0);

    /* Hostis: sem bitstream, flags desconhecidas, prefixo cortado. */
    uint8_t p[6] = { 1, 0, 0, 0, 0x00, 0xAB };
    RD_CHECK(ctx, rd_proto_read_h264(p, 5, &id, &key, &data, &len) == RD_ERR_PROTOCOL);
    p[4] = 0x80;
    RD_CHECK(ctx, rd_proto_read_h264(p, 6, &id, &key, &data, &len) == RD_ERR_PROTOCOL);
    RD_CHECK(ctx, rd_proto_read_h264(p, 3, &id, &key, &data, &len) == RD_ERR_PROTOCOL);
    /* Escrita: sem dados ou sem espaço é erro. */
    RD_CHECK(ctx, rd_proto_h264_prefix(buf, sizeof buf, 1, false, 0) == RD_ERR_INVALID_ARG);
    RD_CHECK(ctx, rd_proto_h264_prefix(buf, 20, 1, false, 10) == RD_ERR_INVALID_ARG);

    size_t n = 0;
    RD_REQUIRE(ctx, rd_proto_write_keyframe_req(buf, sizeof buf, &n) == RD_OK);
    RD_REQUIRE(ctx, rd_proto_header_decode(buf, &h) == RD_OK);
    RD_CHECK(ctx, n == RD_PROTO_HEADER_SIZE && h.type == RD_MSG_KEYFRAME_REQ && h.length == 0);
}

static const rd_test_case CASES[] = {
    { "h264_message",                  test_h264_message },
    { "header_roundtrip_and_limits",   test_header_roundtrip_and_limits },
    { "hello_roundtrip_and_bad_magic", test_hello_roundtrip_and_bad_magic },
    { "input_messages",                test_input_messages },
    { "frame_roundtrip",               test_frame_roundtrip },
    { "frame_rejects_hostile_tiles",   test_frame_rejects_hostile_tiles },
};

const rd_test_case *rd_tests_proto(size_t *count)
{
    *count = sizeof CASES / sizeof CASES[0];
    return CASES;
}
