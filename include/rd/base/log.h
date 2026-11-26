#ifndef RD_BASE_LOG_H
#define RD_BASE_LOG_H

/*
 * Log mínimo, thread-safe, com filtro por nível.
 *
 * Formato: "<nível> <módulo>: <mensagem>\n", inspirado no trace observado
 * (cada linha identifica o componente, o que facilita filtrar com grep).
 */

#include <stdio.h>

typedef enum rd_log_level {
    RD_LOG_DEBUG = 0,
    RD_LOG_INFO,
    RD_LOG_WARN,
    RD_LOG_ERROR,
    RD_LOG_OFF
} rd_log_level;

/* Pode ser chamado de qualquer thread a qualquer momento (atômico). */
void rd_log_set_level(rd_log_level level);
rd_log_level rd_log_get_level(void);

/* Destino do log; NULL volta para stderr. Configure ANTES de criar threads:
 * trocar o FILE* com outras threads logando não é sincronizado. */
void rd_log_set_sink(FILE *sink);

#if defined(__GNUC__) || defined(__clang__)
#define RD_PRINTF_FMT(fmt_idx, args_idx) __attribute__((format(printf, fmt_idx, args_idx)))
#else
#define RD_PRINTF_FMT(fmt_idx, args_idx)
#endif

/* O atributo format faz o compilador checar os argumentos como num printf. */
void rd_log_write(rd_log_level level, const char *module, const char *fmt, ...)
    RD_PRINTF_FMT(3, 4);

#endif /* RD_BASE_LOG_H */
