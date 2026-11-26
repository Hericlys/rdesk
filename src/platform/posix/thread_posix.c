#define _POSIX_C_SOURCE 200809L   /* clock_gettime/nanosleep com -std=c17 estrito */

#include "rd/platform/thread.h"

#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <time.h>
#include <sched.h>
#include <stdint.h>
#include <stdlib.h>

struct rd_thread {
    pthread_t id;
    rd_thread_fn fn;
    void *arg;
    int ret;
};

/* Mesmo contrato de visibilidade da versão Win32: create/join já ordenam a memória. */
static void *rd_thread_trampoline(void *p)
{
    rd_thread *t = p;
    t->ret = t->fn(t->arg);
    return NULL;
}

rd_err rd_thread_create(rd_thread_fn fn, void *arg, rd_thread **out)
{
    if (fn == NULL || out == NULL) {
        return RD_ERR_INVALID_ARG;
    }
    *out = NULL;

    rd_thread *t = calloc(1, sizeof *t);
    if (t == NULL) {
        return RD_ERR_NO_MEMORY;
    }
    t->fn = fn;
    t->arg = arg;

    if (pthread_create(&t->id, NULL, rd_thread_trampoline, t) != 0) {
        free(t);
        return RD_ERR_PLATFORM;
    }
    *out = t;
    return RD_OK;
}

rd_err rd_thread_join(rd_thread **thread, int *ret)
{
    if (thread == NULL || *thread == NULL) {
        return RD_ERR_INVALID_ARG;
    }
    rd_thread *t = *thread;
    if (pthread_join(t->id, NULL) != 0) {
        return RD_ERR_PLATFORM;
    }
    if (ret != NULL) {
        *ret = t->ret;
    }
    free(t);
    *thread = NULL;
    return RD_OK;
}

void rd_thread_yield(void)
{
    sched_yield();
}

/* --- Mutex ---------------------------------------------------------------- */
struct rd_mutex {
    pthread_mutex_t m;
};

rd_err rd_mutex_create(rd_mutex **out)
{
    if (out == NULL) {
        return RD_ERR_INVALID_ARG;
    }
    *out = NULL;
    rd_mutex *mx = malloc(sizeof *mx);
    if (mx == NULL) {
        return RD_ERR_NO_MEMORY;
    }
    if (pthread_mutex_init(&mx->m, NULL) != 0) {
        free(mx);
        return RD_ERR_PLATFORM;
    }
    *out = mx;
    return RD_OK;
}

void rd_mutex_destroy(rd_mutex **mutex)
{
    if (mutex != NULL && *mutex != NULL) {
        pthread_mutex_destroy(&(*mutex)->m);
        free(*mutex);
        *mutex = NULL;
    }
}

void rd_mutex_lock(rd_mutex *mutex)
{
    pthread_mutex_lock(&mutex->m);
}

void rd_mutex_unlock(rd_mutex *mutex)
{
    pthread_mutex_unlock(&mutex->m);
}

/* --- Evento auto-reset: mutex + variável de condição + flag ---------------
 * A flag é necessária porque cond vars podem acordar sem motivo (spurious
 * wakeup) e porque um set() antes do wait() não pode se perder. */
struct rd_event {
    pthread_mutex_t m;
    pthread_cond_t cv;
    bool signaled;
};

rd_err rd_event_create(rd_event **out)
{
    if (out == NULL) {
        return RD_ERR_INVALID_ARG;
    }
    *out = NULL;
    rd_event *e = malloc(sizeof *e);
    if (e == NULL) {
        return RD_ERR_NO_MEMORY;
    }
    pthread_condattr_t attr;
    pthread_condattr_init(&attr);
    pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);   /* imune a ajuste de hora */
    if (pthread_mutex_init(&e->m, NULL) != 0 || pthread_cond_init(&e->cv, &attr) != 0) {
        pthread_condattr_destroy(&attr);
        free(e);
        return RD_ERR_PLATFORM;
    }
    pthread_condattr_destroy(&attr);
    e->signaled = false;
    *out = e;
    return RD_OK;
}

void rd_event_destroy(rd_event **event)
{
    if (event != NULL && *event != NULL) {
        pthread_cond_destroy(&(*event)->cv);
        pthread_mutex_destroy(&(*event)->m);
        free(*event);
        *event = NULL;
    }
}

void rd_event_set(rd_event *event)
{
    pthread_mutex_lock(&event->m);
    event->signaled = true;
    pthread_cond_signal(&event->cv);
    pthread_mutex_unlock(&event->m);
}

rd_err rd_event_wait(rd_event *event, uint32_t timeout_ms)
{
    struct timespec deadline;
    clock_gettime(CLOCK_MONOTONIC, &deadline);
    deadline.tv_sec += (time_t)(timeout_ms / 1000u);
    deadline.tv_nsec += (long)(timeout_ms % 1000u) * 1000000L;
    if (deadline.tv_nsec >= 1000000000L) {
        deadline.tv_sec += 1;
        deadline.tv_nsec -= 1000000000L;
    }

    rd_err result = RD_OK;
    pthread_mutex_lock(&event->m);
    while (!event->signaled) {
        if (pthread_cond_timedwait(&event->cv, &event->m, &deadline) == ETIMEDOUT) {
            result = event->signaled ? RD_OK : RD_ERR_TIMEOUT;
            break;
        }
    }
    event->signaled = false;   /* auto-reset */
    pthread_mutex_unlock(&event->m);
    return result;
}

/* --- Tempo ---------------------------------------------------------------- */
uint64_t rd_time_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

void rd_sleep_ms(uint32_t ms)
{
    struct timespec ts = { .tv_sec = (time_t)(ms / 1000u), .tv_nsec = (long)(ms % 1000u) * 1000000L };
    nanosleep(&ts, NULL);
}
