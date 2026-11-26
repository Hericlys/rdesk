#include "rd/base/arena.h"

#include <assert.h>
#include <stdalign.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct rd_arena {
    unsigned char *base;   /* início da região de dados (logo após este header) */
    size_t capacity;
    size_t used;
};

/* O header é arredondado para max_align_t, garantindo que `base` comece
 * alinhado para qualquer tipo. */
#define RD_ARENA_HEADER_SIZE \
    ((sizeof(struct rd_arena) + alignof(max_align_t) - 1) & ~(alignof(max_align_t) - 1))

static inline int rd_is_pow2(size_t x)
{
    return x != 0 && (x & (x - 1)) == 0;
}

rd_err rd_arena_create(size_t capacity, rd_arena **out)
{
    if (out == NULL || capacity == 0) {
        return RD_ERR_INVALID_ARG;
    }
    *out = NULL;

    if (capacity > SIZE_MAX - RD_ARENA_HEADER_SIZE) {
        return RD_ERR_OVERFLOW;
    }

    /* Uma única alocação para header + dados: menos chamadas ao alocador,
     * melhor localidade de cache e um único free() no destroy. */
    unsigned char *block = malloc(RD_ARENA_HEADER_SIZE + capacity);
    if (block == NULL) {
        return RD_ERR_NO_MEMORY;
    }

    rd_arena *arena = (rd_arena *)(void *)block;
    arena->base = block + RD_ARENA_HEADER_SIZE;
    arena->capacity = capacity;
    arena->used = 0;

    *out = arena;   /* posse transferida ao chamador */
    return RD_OK;
}

void rd_arena_destroy(rd_arena **arena)
{
    if (arena == NULL || *arena == NULL) {
        return;
    }
    free(*arena);
    *arena = NULL;   /* o ponteiro do chamador não fica "pendurado" */
}

rd_err rd_arena_alloc(rd_arena *arena, size_t size, size_t align, void **out)
{
    if (arena == NULL || out == NULL || size == 0) {
        return RD_ERR_INVALID_ARG;
    }
    *out = NULL;

    if (align == 0) {
        align = alignof(max_align_t);
    }
    if (!rd_is_pow2(align)) {
        return RD_ERR_INVALID_ARG;
    }

    /* Padding para alinhar o ENDEREÇO real (não só o offset). Com align
     * potência de 2, (-addr) & (align - 1) dá quantos bytes faltam. */
    uintptr_t addr = (uintptr_t)(arena->base + arena->used);
    size_t pad = (size_t)((0u - addr) & (uintptr_t)(align - 1));

    /* Comparações escritas como subtração para nunca estourar size_t. */
    size_t available = arena->capacity - arena->used;
    if (pad > available || size > available - pad) {
        return RD_ERR_NO_MEMORY;
    }

    *out = arena->base + arena->used + pad;
    arena->used += pad + size;
    return RD_OK;
}

rd_err rd_arena_calloc(rd_arena *arena, size_t size, size_t align, void **out)
{
    rd_err err = rd_arena_alloc(arena, size, align, out);
    if (err == RD_OK) {
        memset(*out, 0, size);
    }
    return err;
}

void rd_arena_reset(rd_arena *arena)
{
    if (arena != NULL) {
        arena->used = 0;
    }
}

rd_arena_mark rd_arena_mark_get(const rd_arena *arena)
{
    return (rd_arena_mark){ .used = arena ? arena->used : 0 };
}

void rd_arena_rewind(rd_arena *arena, rd_arena_mark mark)
{
    if (arena == NULL) {
        return;
    }
    /* Uma marca à frente da posição atual é bug de lógica (marca de outra
     * arena ou já invalidada por um reset): falha alto no Debug. */
    assert(mark.used <= arena->used);
    if (mark.used <= arena->used) {
        arena->used = mark.used;
    }
}

size_t rd_arena_used(const rd_arena *arena)
{
    return arena ? arena->used : 0;
}

size_t rd_arena_capacity(const rd_arena *arena)
{
    return arena ? arena->capacity : 0;
}
