#include "rd/base/ring.h"

#include <stdalign.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>

/* Tamanho típico de linha de cache em x86-64 e na maioria dos ARM64. */
#define RD_CACHE_LINE 64

/*
 * Estado de um dos lados. `index` é ESCRITO só pelo dono do lado e LIDO pelo
 * outro; `held` só é tocado pelo dono (não precisa ser atômico).
 */
typedef struct rd_ring_side {
    atomic_size_t index;   /* contador monotônico; posição = index & mask */
    bool held;             /* slot adquirido e ainda não commit/release */
} rd_ring_side;

struct rd_ring {
    /*
     * False sharing: se `prod` e `cons` ficassem na mesma linha de cache,
     * cada escrita de uma thread invalidaria a linha na CPU da outra, e o
     * ring ficaria várias vezes mais lento sem nenhum lock visível.
     * Os paddings de uma linha inteira garantem que eles caiam em linhas
     * diferentes sem exigir malloc com alinhamento de 64 bytes.
     */
    rd_ring_side prod;
    unsigned char pad0_[RD_CACHE_LINE];
    rd_ring_side cons;
    unsigned char pad1_[RD_CACHE_LINE];

    /* Campos imutáveis após o create: leitura concorrente é segura. */
    size_t mask;
    size_t slot_size;
    size_t slot_stride;    /* slot_size arredondado para max_align_t */
    size_t *lens;          /* bytes úteis de cada slot */
    unsigned char *data;
};

static inline size_t rd_align_up(size_t x, size_t a)
{
    return (x + a - 1) & ~(a - 1);
}

rd_err rd_ring_create(size_t slots, size_t slot_size, rd_ring **out)
{
    if (out == NULL) {
        return RD_ERR_INVALID_ARG;
    }
    *out = NULL;
    if (slots < 2 || (slots & (slots - 1)) != 0 || slot_size == 0) {
        return RD_ERR_INVALID_ARG;
    }

    const size_t align = alignof(max_align_t);
    if (slot_size > SIZE_MAX - align) {
        return RD_ERR_OVERFLOW;
    }
    size_t stride = rd_align_up(slot_size, align);

    /* Layout em uma alocação: [header][lens[slots]][data[slots * stride]] */
    size_t header = rd_align_up(sizeof(struct rd_ring), align);
    if (slots > (SIZE_MAX - header) / sizeof(size_t)) {
        return RD_ERR_OVERFLOW;
    }
    size_t lens_bytes = rd_align_up(slots * sizeof(size_t), align);
    if (slots > SIZE_MAX / stride) {
        return RD_ERR_OVERFLOW;
    }
    size_t data_bytes = slots * stride;
    if (data_bytes > SIZE_MAX - header - lens_bytes) {
        return RD_ERR_OVERFLOW;
    }

    unsigned char *block = malloc(header + lens_bytes + data_bytes);
    if (block == NULL) {
        return RD_ERR_NO_MEMORY;
    }

    rd_ring *ring = (rd_ring *)(void *)block;
    atomic_init(&ring->prod.index, 0);
    atomic_init(&ring->cons.index, 0);
    ring->prod.held = false;
    ring->cons.held = false;
    ring->mask = slots - 1;
    ring->slot_size = slot_size;
    ring->slot_stride = stride;
    ring->lens = (size_t *)(void *)(block + header);
    ring->data = block + header + lens_bytes;

    *out = ring;
    return RD_OK;
}

void rd_ring_destroy(rd_ring **ring)
{
    if (ring == NULL || *ring == NULL) {
        return;
    }
    free(*ring);
    *ring = NULL;
}

/* --- Produtor ------------------------------------------------------------ */

void *rd_ring_write_acquire(rd_ring *ring)
{
    if (ring == NULL || ring->prod.held) {
        return NULL;
    }
    /* O próprio índice: relaxed basta (só esta thread o escreve). */
    size_t head = atomic_load_explicit(&ring->prod.index, memory_order_relaxed);
    /* O índice do outro lado: acquire, para "ver" que o consumidor terminou
     * de ler o slot antes de o reutilizarmos. */
    size_t tail = atomic_load_explicit(&ring->cons.index, memory_order_acquire);

    if (head - tail > ring->mask) {   /* head - tail == slots: cheio */
        return NULL;
    }
    ring->prod.held = true;
    return ring->data + (head & ring->mask) * ring->slot_stride;
}

rd_err rd_ring_write_commit(rd_ring *ring, size_t len)
{
    if (ring == NULL || !ring->prod.held || len > ring->slot_size) {
        return RD_ERR_INVALID_ARG;
    }
    size_t head = atomic_load_explicit(&ring->prod.index, memory_order_relaxed);
    ring->lens[head & ring->mask] = len;
    ring->prod.held = false;
    /* release: tudo que escrevemos no slot (e em lens) fica visível para o
     * consumidor ANTES de ele enxergar o novo head. */
    atomic_store_explicit(&ring->prod.index, head + 1, memory_order_release);
    return RD_OK;
}

/* --- Consumidor ---------------------------------------------------------- */

const void *rd_ring_read_acquire(rd_ring *ring, size_t *len)
{
    if (ring == NULL || len == NULL || ring->cons.held) {
        return NULL;
    }
    size_t tail = atomic_load_explicit(&ring->cons.index, memory_order_relaxed);
    size_t head = atomic_load_explicit(&ring->prod.index, memory_order_acquire);

    if (head == tail) {
        return NULL;   /* vazio */
    }
    size_t idx = tail & ring->mask;
    *len = ring->lens[idx];
    ring->cons.held = true;
    return ring->data + idx * ring->slot_stride;
}

rd_err rd_ring_read_release(rd_ring *ring)
{
    if (ring == NULL || !ring->cons.held) {
        return RD_ERR_INVALID_ARG;
    }
    size_t tail = atomic_load_explicit(&ring->cons.index, memory_order_relaxed);
    ring->cons.held = false;
    /* release: nossas leituras do slot terminam antes de o produtor poder
     * sobrescrevê-lo. */
    atomic_store_explicit(&ring->cons.index, tail + 1, memory_order_release);
    return RD_OK;
}

/* --- Consultas ----------------------------------------------------------- */

size_t rd_ring_slot_size(const rd_ring *ring)
{
    return ring ? ring->slot_size : 0;
}

size_t rd_ring_capacity(const rd_ring *ring)
{
    return ring ? ring->mask + 1 : 0;
}

size_t rd_ring_count(const rd_ring *ring)
{
    if (ring == NULL) {
        return 0;
    }
    /* Leia tail antes de head: assim head >= tail e a subtração não "dá a volta". */
    size_t tail = atomic_load_explicit(&((rd_ring *)ring)->cons.index, memory_order_acquire);
    size_t head = atomic_load_explicit(&((rd_ring *)ring)->prod.index, memory_order_acquire);
    return head - tail;
}
