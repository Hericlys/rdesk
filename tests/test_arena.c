#include <stdint.h>
#include <string.h>

#include "rd/base/arena.h"
#include "rd_test.h"

static void test_create_destroy_nulls_pointer(rd_test_ctx *ctx)
{
    rd_arena *a = NULL;
    RD_REQUIRE(ctx, rd_arena_create(1024, &a) == RD_OK);
    RD_CHECK(ctx, a != NULL);
    RD_CHECK(ctx, rd_arena_capacity(a) == 1024);
    rd_arena_destroy(&a);
    RD_CHECK(ctx, a == NULL);
    rd_arena_destroy(&a);   /* destroy duplo é inofensivo */
}

static void test_invalid_args(rd_test_ctx *ctx)
{
    rd_arena *a = NULL;
    RD_CHECK(ctx, rd_arena_create(0, &a) == RD_ERR_INVALID_ARG);
    RD_CHECK(ctx, rd_arena_create(16, NULL) == RD_ERR_INVALID_ARG);
    RD_CHECK(ctx, rd_arena_create(SIZE_MAX, &a) == RD_ERR_OVERFLOW);

    RD_REQUIRE(ctx, rd_arena_create(64, &a) == RD_OK);
    void *p = NULL;
    RD_CHECK(ctx, rd_arena_alloc(a, 8, 3, &p) == RD_ERR_INVALID_ARG);   /* align não é 2^n */
    RD_CHECK(ctx, rd_arena_alloc(a, 0, 0, &p) == RD_ERR_INVALID_ARG);
    rd_arena_destroy(&a);
}

static void test_alignment_respected(rd_test_ctx *ctx)
{
    rd_arena *a = NULL;
    RD_REQUIRE(ctx, rd_arena_create(4096, &a) == RD_OK);

    void *p = NULL;
    RD_REQUIRE(ctx, rd_arena_alloc(a, 1, 1, &p) == RD_OK);   /* desalinha o cursor */
    const size_t aligns[] = { 2, 4, 8, 16, 32, 64, 256 };
    for (size_t i = 0; i < sizeof aligns / sizeof aligns[0]; i++) {
        RD_REQUIRE(ctx, rd_arena_alloc(a, 3, aligns[i], &p) == RD_OK);
        RD_CHECK(ctx, ((uintptr_t)p & (aligns[i] - 1)) == 0);
    }
    rd_arena_destroy(&a);
}

static void test_exhaustion_and_reset(rd_test_ctx *ctx)
{
    rd_arena *a = NULL;
    RD_REQUIRE(ctx, rd_arena_create(128, &a) == RD_OK);

    void *p = NULL;
    RD_CHECK(ctx, rd_arena_alloc(a, 128, 1, &p) == RD_OK);
    RD_CHECK(ctx, rd_arena_alloc(a, 1, 1, &p) == RD_ERR_NO_MEMORY);
    RD_CHECK(ctx, p == NULL);   /* em falha, a saída é zerada */
    RD_CHECK(ctx, rd_arena_alloc(a, SIZE_MAX, 1, &p) == RD_ERR_NO_MEMORY);

    rd_arena_reset(a);
    RD_CHECK(ctx, rd_arena_used(a) == 0);
    RD_CHECK(ctx, rd_arena_alloc(a, 64, 1, &p) == RD_OK);
    rd_arena_destroy(&a);
}

static void test_mark_rewind_and_calloc(rd_test_ctx *ctx)
{
    rd_arena *a = NULL;
    RD_REQUIRE(ctx, rd_arena_create(256, &a) == RD_OK);

    void *keep = NULL;
    RD_REQUIRE(ctx, rd_arena_alloc(a, 16, 0, &keep) == RD_OK);
    memset(keep, 0x5A, 16);

    rd_arena_mark m = rd_arena_mark_get(a);
    void *tmp = NULL;
    RD_REQUIRE(ctx, rd_arena_alloc(a, 100, 0, &tmp) == RD_OK);
    memset(tmp, 0xFF, 100);
    rd_arena_rewind(a, m);
    RD_CHECK(ctx, rd_arena_used(a) == m.used);

    /* A região reaproveitada vem zerada pelo calloc, apesar do 0xFF anterior. */
    unsigned char *z = NULL;
    RD_REQUIRE(ctx, rd_arena_calloc(a, 100, 0, (void **)&z) == RD_OK);
    int all_zero = 1;
    for (size_t i = 0; i < 100; i++) {
        all_zero &= (z[i] == 0);
    }
    RD_CHECK(ctx, all_zero);
    RD_CHECK(ctx, ((unsigned char *)keep)[15] == 0x5A);   /* alocação anterior intacta */
    rd_arena_destroy(&a);
}

static const rd_test_case CASES[] = {
    { "create_destroy_nulls_pointer", test_create_destroy_nulls_pointer },
    { "invalid_args",                 test_invalid_args },
    { "alignment_respected",          test_alignment_respected },
    { "exhaustion_and_reset",         test_exhaustion_and_reset },
    { "mark_rewind_and_calloc",       test_mark_rewind_and_calloc },
};

const rd_test_case *rd_tests_arena(size_t *count)
{
    *count = sizeof CASES / sizeof CASES[0];
    return CASES;
}
