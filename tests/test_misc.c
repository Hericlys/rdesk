#include <stdio.h>
#include <string.h>

#include "rd/base/err.h"
#include "rd/base/log.h"
#include "rd_test.h"

static void test_err_strings(rd_test_ctx *ctx)
{
    RD_CHECK(ctx, strcmp(rd_err_str(RD_OK), "ok") == 0);
    RD_CHECK(ctx, strcmp(rd_err_str(RD_ERR_FULL), "full") == 0);
    RD_CHECK(ctx, strcmp(rd_err_str((rd_err)999), "unknown error") == 0);
    RD_CHECK(ctx, strcmp(rd_err_str((rd_err)-1), "unknown error") == 0);
}

static void test_log_filter_and_format(rd_test_ctx *ctx)
{
    FILE *f = tmpfile();
    RD_REQUIRE(ctx, f != NULL);
    rd_log_set_sink(f);
    rd_log_set_level(RD_LOG_WARN);

    rd_log_write(RD_LOG_INFO, "test", "nao deve aparecer %d", 1);
    rd_log_write(RD_LOG_ERROR, "net.relay", "falhou com %s", "timeout");

    char big[4096];
    memset(big, 'x', sizeof big - 1);
    big[sizeof big - 1] = '\0';
    rd_log_write(RD_LOG_WARN, "trunc", "%s", big);   /* não pode estourar a stack */

    rd_log_set_sink(NULL);
    rd_log_set_level(RD_LOG_INFO);

    char line[2048];
    rewind(f);
    RD_REQUIRE(ctx, fgets(line, sizeof line, f) != NULL);
    RD_CHECK(ctx, strcmp(line, "error net.relay: falhou com timeout\n") == 0);
    RD_REQUIRE(ctx, fgets(line, sizeof line, f) != NULL);
    size_t n = strlen(line);
    RD_CHECK(ctx, n < 1024 && line[n - 1] == '\n');
    RD_CHECK(ctx, n >= 4 && memcmp(line + n - 4, "...\n", 4) == 0);
    RD_CHECK(ctx, fgets(line, sizeof line, f) == NULL);   /* só 2 linhas */
    fclose(f);
}

static const rd_test_case CASES[] = {
    { "err_strings",           test_err_strings },
    { "log_filter_and_format", test_log_filter_and_format },
};

const rd_test_case *rd_tests_misc(size_t *count)
{
    *count = sizeof CASES / sizeof CASES[0];
    return CASES;
}
