#include "rd/platform/thread.h"

#include <process.h>   /* _beginthreadex */
#include <stdlib.h>
#include <windows.h>

struct rd_thread {
    HANDLE handle;
    rd_thread_fn fn;
    void *arg;
    int ret;
};

/*
 * _beginthreadex (e não CreateThread): inicializa o estado por-thread da CRT
 * (errno, buffers de strtok etc.) corretamente.
 *
 * Visibilidade de memória: fn/arg são escritos ANTES da criação da thread e
 * `ret` é lido DEPOIS do join; criação e join já estabelecem "happens-before",
 * então nenhum atômico é necessário nesses campos.
 */
static unsigned __stdcall rd_thread_trampoline(void *p)
{
    rd_thread *t = p;
    t->ret = t->fn(t->arg);
    return 0;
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

    uintptr_t h = _beginthreadex(NULL, 0, rd_thread_trampoline, t, 0, NULL);
    if (h == 0) {
        free(t);
        return RD_ERR_PLATFORM;
    }
    t->handle = (HANDLE)h;
    *out = t;
    return RD_OK;
}

rd_err rd_thread_join(rd_thread **thread, int *ret)
{
    if (thread == NULL || *thread == NULL) {
        return RD_ERR_INVALID_ARG;
    }
    rd_thread *t = *thread;

    if (WaitForSingleObject(t->handle, INFINITE) != WAIT_OBJECT_0) {
        return RD_ERR_PLATFORM;   /* não libera: a thread pode ainda estar viva */
    }
    if (ret != NULL) {
        *ret = t->ret;
    }
    CloseHandle(t->handle);
    free(t);
    *thread = NULL;
    return RD_OK;
}

void rd_thread_yield(void)
{
    SwitchToThread();
}

/* --- Mutex: SRWLOCK ------------------------------------------------------
 * SRWLOCK é o lock mais leve do Windows: sem syscall quando não há disputa,
 * sem inicialização que possa falhar e sem precisar de "Delete". */
struct rd_mutex {
    SRWLOCK lock;
};

rd_err rd_mutex_create(rd_mutex **out)
{
    if (out == NULL) {
        return RD_ERR_INVALID_ARG;
    }
    rd_mutex *m = malloc(sizeof *m);
    if (m == NULL) {
        *out = NULL;
        return RD_ERR_NO_MEMORY;
    }
    InitializeSRWLock(&m->lock);
    *out = m;
    return RD_OK;
}

void rd_mutex_destroy(rd_mutex **mutex)
{
    if (mutex != NULL && *mutex != NULL) {
        free(*mutex);
        *mutex = NULL;
    }
}

void rd_mutex_lock(rd_mutex *mutex)
{
    AcquireSRWLockExclusive(&mutex->lock);
}

void rd_mutex_unlock(rd_mutex *mutex)
{
    ReleaseSRWLockExclusive(&mutex->lock);
}

/* --- Evento: auto-reset nativo -------------------------------------------- */
struct rd_event {
    HANDLE handle;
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
    e->handle = CreateEventW(NULL, FALSE /* auto-reset */, FALSE, NULL);
    if (e->handle == NULL) {
        free(e);
        return RD_ERR_PLATFORM;
    }
    *out = e;
    return RD_OK;
}

void rd_event_destroy(rd_event **event)
{
    if (event != NULL && *event != NULL) {
        CloseHandle((*event)->handle);
        free(*event);
        *event = NULL;
    }
}

void rd_event_set(rd_event *event)
{
    SetEvent(event->handle);
}

rd_err rd_event_wait(rd_event *event, uint32_t timeout_ms)
{
    DWORD r = WaitForSingleObject(event->handle, timeout_ms);
    if (r == WAIT_OBJECT_0) {
        return RD_OK;
    }
    return r == WAIT_TIMEOUT ? RD_ERR_TIMEOUT : RD_ERR_PLATFORM;
}

/* --- Tempo ---------------------------------------------------------------- */
uint64_t rd_time_ms(void)
{
    return GetTickCount64();   /* monotônico, resolução ~10-16 ms: ok para pacing */
}

void rd_sleep_ms(uint32_t ms)
{
    Sleep(ms);
}
