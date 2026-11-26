#ifndef RD_PLATFORM_THREAD_H
#define RD_PLATFORM_THREAD_H

/*
 * Interface de threads implementada por src/platform/<so>/.
 *
 * Por que não usar <threads.h> do C11? Ele é opcional no padrão
 * (__STDC_NO_THREADS__) e o suporte no Windows é incompleto. Uma interface
 * própria e pequena mantém o core portável e isola a API do SO num só lugar.
 */

#include <stdint.h>

#include "rd/base/err.h"

typedef struct rd_thread rd_thread;

typedef int (*rd_thread_fn)(void *arg);

/* Posse: o chamador é dono de *out e precisa chamar rd_thread_join(). */
rd_err rd_thread_create(rd_thread_fn fn, void *arg, rd_thread **out);

/* Espera a thread terminar, guarda o retorno de fn em *ret (pode ser NULL),
 * libera os recursos e escreve NULL em *thread. */
rd_err rd_thread_join(rd_thread **thread, int *ret);

/* Cede o restante da fatia de tempo da CPU para outra thread. */
void rd_thread_yield(void);

/* --- Mutex ---------------------------------------------------------------
 * Para seções críticas CURTAS (copiar um tile, enviar uma mensagem). Não
 * recursivo: travar duas vezes na mesma thread é deadlock. Regra do projeto:
 * nunca segurar dois mutexes ao mesmo tempo (evita deadlock por ordem). */
typedef struct rd_mutex rd_mutex;

rd_err rd_mutex_create(rd_mutex **out);
void   rd_mutex_destroy(rd_mutex **mutex);
void   rd_mutex_lock(rd_mutex *mutex);
void   rd_mutex_unlock(rd_mutex *mutex);

/* --- Evento com reset automático -----------------------------------------
 * rd_event_set() acorda UMA espera e volta a "não sinalizado" sozinho.
 * Usado para "o viewer confirmou o frame" (controle de fluxo). */
typedef struct rd_event rd_event;

rd_err rd_event_create(rd_event **out);
void   rd_event_destroy(rd_event **event);
void   rd_event_set(rd_event *event);
/* RD_OK se sinalizado, RD_ERR_TIMEOUT se o tempo esgotou. */
rd_err rd_event_wait(rd_event *event, uint32_t timeout_ms);

/* --- Tempo ---------------------------------------------------------------- */
uint64_t rd_time_ms(void);           /* relógio monotônico (não volta com ajuste de hora) */
void     rd_sleep_ms(uint32_t ms);

#endif /* RD_PLATFORM_THREAD_H */
