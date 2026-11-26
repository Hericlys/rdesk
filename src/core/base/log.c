#include "rd/base/log.h"

#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

/* Nível atômico: pode ser trocado em runtime enquanto outras threads logam. */
static atomic_int g_level = RD_LOG_INFO;
static FILE *g_sink = NULL;   /* NULL = stderr (resolvido na hora de escrever) */

static const char *const LEVEL_NAMES[] = {
    [RD_LOG_DEBUG] = "debug",
    [RD_LOG_INFO]  = " info",
    [RD_LOG_WARN]  = " warn",
    [RD_LOG_ERROR] = "error",
};

/* Uma linha de log nunca usa heap: buffer fixo na stack, truncado se preciso. */
#define RD_LOG_LINE_MAX 1024

void rd_log_set_level(rd_log_level level)
{
    atomic_store_explicit(&g_level, (int)level, memory_order_relaxed);
}

rd_log_level rd_log_get_level(void)
{
    return (rd_log_level)atomic_load_explicit(&g_level, memory_order_relaxed);
}

void rd_log_set_sink(FILE *sink)
{
    g_sink = sink;
}

void rd_log_write(rd_log_level level, const char *module, const char *fmt, ...)
{
    if (level < RD_LOG_DEBUG || level >= RD_LOG_OFF ||
        (int)level < atomic_load_explicit(&g_level, memory_order_relaxed)) {
        return;   /* filtro barato antes de qualquer formatação */
    }

    char line[RD_LOG_LINE_MAX];
    int prefix = snprintf(line, sizeof line, "%s %s: ",
                          LEVEL_NAMES[level], module ? module : "-");
    if (prefix < 0) {
        return;
    }
    size_t used = (size_t)prefix < sizeof line ? (size_t)prefix : sizeof line - 1;

    va_list args;
    va_start(args, fmt);
    int body = vsnprintf(line + used, sizeof line - used, fmt, args);
    va_end(args);
    if (body < 0) {
        return;
    }
    used += (size_t)body;

    /* Truncado: marca com "..." e garante espaço para o '\n'. */
    if (used >= sizeof line - 1) {
        used = sizeof line - 2;
        memcpy(line + used - 3, "...", 3);
    }
    line[used++] = '\n';

    /*
     * Por que não há mutex aqui? Cada chamada de stdio trava o FILE
     * internamente (POSIX e CRT da Microsoft). Montando a linha inteira antes
     * e usando UM fwrite, linhas de threads diferentes nunca se misturam.
     */
    FILE *out = g_sink ? g_sink : stderr;
    fwrite(line, 1, used, out);
    if (level >= RD_LOG_WARN) {
        fflush(out);   /* erros não podem se perder num crash logo depois */
    }
}
