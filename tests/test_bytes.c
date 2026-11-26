#include <stdint.h>
#include <string.h>

#include "rd/base/bytes.h"
#include "rd_test.h"

static void test_put_get_little_endian(rd_test_ctx *ctx)
{
    uint8_t b[8];
    rd_put_u32le(b, 0x11223344u);
    /* O byte menos significativo vem primeiro, independente da CPU. */
    RD_CHECK(ctx, b[0] == 0x44 && b[1] == 0x33 && b[2] == 0x22 && b[3] == 0x11);
    RD_CHECK(ctx, rd_get_u32le(b) == 0x11223344u);

    rd_put_u16le(b, 0xBEEF);
    RD_CHECK(ctx, b[0] == 0xEF && b[1] == 0xBE);
    RD_CHECK(ctx, rd_get_u16le(b) == 0xBEEF);

    rd_put_u64le(b, 0x0102030405060708ull);
    RD_CHECK(ctx, b[0] == 0x08 && b[7] == 0x01);
    RD_CHECK(ctx, rd_get_u64le(b) == 0x0102030405060708ull);
}

static void test_writer_reader_roundtrip(rd_test_ctx *ctx)
{
    uint8_t buf[15];
    rd_writer w = rd_writer_init(buf, sizeof buf);
    rd_write_u8(&w, 0xAB);
    rd_write_u16(&w, 0x1234);
    rd_write_u32(&w, 0xDEADBEEFu);
    rd_write_u64(&w, UINT64_MAX);
    RD_REQUIRE(ctx, !w.failed);
    RD_CHECK(ctx, w.pos == 15);

    rd_reader r = rd_reader_init(buf, w.pos);
    RD_CHECK(ctx, rd_read_u8(&r) == 0xAB);
    RD_CHECK(ctx, rd_read_u16(&r) == 0x1234);
    RD_CHECK(ctx, rd_read_u32(&r) == 0xDEADBEEFu);
    RD_CHECK(ctx, rd_read_u64(&r) == UINT64_MAX);
    RD_CHECK(ctx, !r.failed && r.pos == r.len);
}

static void test_writer_overflow_is_sticky(rd_test_ctx *ctx)
{
    uint8_t buf[5];
    memset(buf, 0xCC, sizeof buf);
    rd_writer w = rd_writer_init(buf, 4);   /* só 4 dos 5 bytes disponíveis */
    rd_write_u32(&w, 1);
    rd_write_u8(&w, 2);        /* não cabe: marca falha */
    rd_write_u8(&w, 3);        /* ignorado, mesmo que "coubesse" depois */
    RD_CHECK(ctx, w.failed);
    RD_CHECK(ctx, w.pos == 4);
    RD_CHECK(ctx, buf[4] == 0xCC);   /* nada escrito além do limite */
}

static void test_reader_truncated_input(rd_test_ctx *ctx)
{
    const uint8_t buf[3] = { 1, 2, 3 };
    rd_reader r = rd_reader_init(buf, sizeof buf);
    uint32_t v = rd_read_u32(&r);   /* pede 4 de 3 bytes */
    RD_CHECK(ctx, r.failed);
    RD_CHECK(ctx, v == 0);
    RD_CHECK(ctx, rd_read_u8(&r) == 0);   /* continua falhando */
    RD_CHECK(ctx, r.pos == 0);
}

static const rd_test_case CASES[] = {
    { "put_get_little_endian",     test_put_get_little_endian },
    { "writer_reader_roundtrip",   test_writer_reader_roundtrip },
    { "writer_overflow_is_sticky", test_writer_overflow_is_sticky },
    { "reader_truncated_input",    test_reader_truncated_input },
};

const rd_test_case *rd_tests_bytes(size_t *count)
{
    *count = sizeof CASES / sizeof CASES[0];
    return CASES;
}
