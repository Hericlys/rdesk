#ifndef RD_BASE_ARENA_H
#define RD_BASE_ARENA_H

/*
 * Arena (bump allocator) de capacidade fixa.
 *
 * Uso típico: memória de vida curta e conhecida (um frame, um pacote, uma
 * sessão). Alocar é só avançar um ponteiro (O(1), sem lock, sem fragmentação),
 * e liberar é resetar tudo de uma vez. Isso substitui centenas de malloc/free
 * no caminho quente por zero chamadas ao alocador do sistema.
 *
 * Posse:
 *   - rd_arena_create() aloca UM bloco; o chamador é dono da arena e libera
 *     com rd_arena_destroy().
 *   - Ponteiros de rd_arena_alloc() pertencem à ARENA: nunca chame free()
 *     neles. São válidos até o próximo rd_arena_reset()/rewind/destroy.
 *
 * Concorrência: NÃO é thread-safe. Use uma arena por thread (o que também
 * elimina disputa entre threads).
 */

#include <stddef.h>
#include "rd/base/err.h"

typedef struct rd_arena rd_arena;   /* tipo opaco: layout só existe em arena.c */

/* Posição salva para desfazer alocações temporárias (ver rd_arena_rewind). */
typedef struct rd_arena_mark {
    size_t used;
} rd_arena_mark;

rd_err rd_arena_create(size_t capacity, rd_arena **out);

/* Libera a arena e escreve NULL em *arena (proteção contra use-after-free). */
void rd_arena_destroy(rd_arena **arena);

/* align deve ser potência de 2 (0 = alinhamento padrão de max_align_t). */
rd_err rd_arena_alloc(rd_arena *arena, size_t size, size_t align, void **out);

/* Igual a rd_arena_alloc, mas zera a memória devolvida. */
rd_err rd_arena_calloc(rd_arena *arena, size_t size, size_t align, void **out);

void rd_arena_reset(rd_arena *arena);
rd_arena_mark rd_arena_mark_get(const rd_arena *arena);
void rd_arena_rewind(rd_arena *arena, rd_arena_mark mark);

size_t rd_arena_used(const rd_arena *arena);
size_t rd_arena_capacity(const rd_arena *arena);

#endif /* RD_BASE_ARENA_H */
