#include <stdint.h>
#include <string.h>

#include "rd/base/bytes.h"
#include "rd/base/ring.h"
#include "rd/platform/thread.h"
#include "rd_test.h"

static void test_create_validation(rd_test_ctx *ctx)
{
    rd_ring *r = NULL;
    RD_CHECK(ctx, rd_ring_create(3, 8, &r) == RD_ERR_INVALID_ARG);   /* não é 2^n */
    RD_CHECK(ctx, rd_ring_create(1, 8, &r) == RD_ERR_INVALID_ARG);
    RD_CHECK(ctx, rd_ring_create(4, 0, &r) == RD_ERR_INVALID_ARG);
    RD_CHECK(ctx, rd_ring_create(4, SIZE_MAX, &r) == RD_ERR_OVERFLOW);
    RD_REQUIRE(ctx, rd_ring_create(4, 8, &r) == RD_OK);
    RD_CHECK(ctx, rd_ring_capacity(r) == 4 && rd_ring_slot_size(r) == 8);
    rd_ring_destroy(&r);
    RD_CHECK(ctx, r == NULL);
}

static void test_fifo_full_empty(rd_test_ctx *ctx)
{
    rd_ring *r = NULL;
    RD_REQUIRE(ctx, rd_ring_create(4, sizeof(uint32_t), &r) == RD_OK);

    size_t len = 0;
    RD_CHECK(ctx, rd_ring_read_acquire(r, &len) == NULL);   /* vazio */

    for (uint32_t i = 0; i < 4; i++) {
        uint8_t *slot = rd_ring_write_acquire(r);
        RD_REQUIRE(ctx, slot != NULL);
        rd_put_u32le(slot, i);
        RD_REQUIRE(ctx, rd_ring_write_commit(r, 4) == RD_OK);
    }
    RD_CHECK(ctx, rd_ring_count(r) == 4);
    RD_CHECK(ctx, rd_ring_write_acquire(r) == NULL);        /* cheio */

    for (uint32_t i = 0; i < 4; i++) {
        const uint8_t *slot = rd_ring_read_acquire(r, &len);
        RD_REQUIRE(ctx, slot != NULL);
        RD_CHECK(ctx, len == 4 && rd_get_u32le(slot) == i); /* ordem FIFO */
        RD_REQUIRE(ctx, rd_ring_read_release(r) == RD_OK);
    }
    RD_CHECK(ctx, rd_ring_count(r) == 0);
    rd_ring_destroy(&r);
}

static void test_protocol_misuse(rd_test_ctx *ctx)
{
    rd_ring *r = NULL;
    RD_REQUIRE(ctx, rd_ring_create(2, 8, &r) == RD_OK);

    RD_CHECK(ctx, rd_ring_write_commit(r, 1) == RD_ERR_INVALID_ARG);   /* commit sem acquire */
    RD_CHECK(ctx, rd_ring_read_release(r) == RD_ERR_INVALID_ARG);      /* release sem acquire */

    RD_REQUIRE(ctx, rd_ring_write_acquire(r) != NULL);
    RD_CHECK(ctx, rd_ring_write_acquire(r) == NULL);                   /* acquire duplo */
    RD_CHECK(ctx, rd_ring_write_commit(r, 9) == RD_ERR_INVALID_ARG);   /* len > slot_size */
    RD_CHECK(ctx, rd_ring_write_commit(r, 8) == RD_OK);
    rd_ring_destroy(&r);
}

/* --- Teste concorrente: 1 produtor, 1 consumidor ------------------------
 * Cada mensagem leva um número de sequência e um checksum. Se a ordenação de
 * memória estivesse errada, o consumidor veria um slot "meio escrito"
 * (checksum errado) ou fora de ordem. Rode também com TSan no Linux. */

enum { RD_MSG_COUNT = 200000, RD_MSG_SIZE = 32 };

typedef struct rd_spsc_ctx {
    rd_ring *ring;
    uint64_t errors;     /* escrito só pelo consumidor; lido após o join */
    uint64_t received;
} rd_spsc_ctx;

static uint32_t rd_msg_checksum(uint64_t seq)
{
    return (uint32_t)(seq * 2654435761u) ^ 0xA5A5A5A5u;
}

static int rd_producer(void *arg)
{
    rd_spsc_ctx *c = arg;
    for (uint64_t seq = 0; seq < RD_MSG_COUNT; seq++) {
        uint8_t *slot;
        while ((slot = rd_ring_write_acquire(c->ring)) == NULL) {
            rd_thread_yield();   /* cheio: cede a CPU ao consumidor */
        }
        rd_put_u64le(slot, seq);
        rd_put_u32le(slot + 8, rd_msg_checksum(seq));
        memset(slot + 12, (int)(seq & 0xFF), RD_MSG_SIZE - 12);
        rd_ring_write_commit(c->ring, RD_MSG_SIZE);
    }
    return 0;
}

static int rd_consumer(void *arg)
{
    rd_spsc_ctx *c = arg;
    uint64_t expected = 0;
    while (expected < RD_MSG_COUNT) {
        size_t len = 0;
        const uint8_t *slot = rd_ring_read_acquire(c->ring, &len);
        if (slot == NULL) {
            rd_thread_yield();
            continue;
        }
        uint64_t seq = rd_get_u64le(slot);
        int ok = len == RD_MSG_SIZE && seq == expected &&
                 rd_get_u32le(slot + 8) == rd_msg_checksum(seq) &&
                 slot[RD_MSG_SIZE - 1] == (uint8_t)(seq & 0xFF);
        if (!ok) {
            c->errors++;
        }
        rd_ring_read_release(c->ring);
        expected++;
        c->received++;
    }
    return 0;
}

static void test_spsc_two_threads(rd_test_ctx *ctx)
{
    rd_spsc_ctx c = { 0 };
    RD_REQUIRE(ctx, rd_ring_create(64, RD_MSG_SIZE, &c.ring) == RD_OK);

    rd_thread *prod = NULL;
    rd_thread *cons = NULL;
    RD_REQUIRE(ctx, rd_thread_create(rd_consumer, &c, &cons) == RD_OK);
    RD_REQUIRE(ctx, rd_thread_create(rd_producer, &c, &prod) == RD_OK);
    RD_CHECK(ctx, rd_thread_join(&prod, NULL) == RD_OK);
    RD_CHECK(ctx, rd_thread_join(&cons, NULL) == RD_OK);
    RD_CHECK(ctx, prod == NULL && cons == NULL);

    RD_CHECK(ctx, c.received == RD_MSG_COUNT);
    RD_CHECK(ctx, c.errors == 0);
    RD_CHECK(ctx, rd_ring_count(c.ring) == 0);
    rd_ring_destroy(&c.ring);
}

static const rd_test_case CASES[] = {
    { "create_validation", test_create_validation },
    { "fifo_full_empty",   test_fifo_full_empty },
    { "protocol_misuse",   test_protocol_misuse },
    { "spsc_two_threads",  test_spsc_two_threads },
};

const rd_test_case *rd_tests_ring(size_t *count)
{
    *count = sizeof CASES / sizeof CASES[0];
    return CASES;
}
