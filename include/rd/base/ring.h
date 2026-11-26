#ifndef RD_BASE_RING_H
#define RD_BASE_RING_H

/*
 * Ring buffer SPSC (single-producer / single-consumer) lock-free, de slots
 * de tamanho fixo. Liga dois estágios do pipeline (ex.: captura -> encoder).
 *
 * Por que SPSC e não uma fila com mutex?
 *   Com exatamente um produtor e um consumidor, cada índice só é ESCRITO por
 *   uma thread. Basta publicar com release e ler com acquire (stdatomic.h):
 *   não há lock, não há syscall, não há inversão de prioridade.
 *
 * Fluxo zero-cópia:
 *   produtor: p = rd_ring_write_acquire(r);  ...preenche p...;  rd_ring_write_commit(r, len);
 *   consumidor: p = rd_ring_read_acquire(r, &len); ...usa p...; rd_ring_read_release(r);
 *
 * Posse dos slots:
 *   - Entre write_acquire e write_commit, o slot pertence ao produtor.
 *   - Entre read_acquire e read_release, o slot pertence ao consumidor.
 *   - Fora disso, o ponteiro obtido NÃO pode mais ser usado.
 * Posse do ring: o chamador de rd_ring_create() libera com rd_ring_destroy(),
 * somente depois que produtor e consumidor terminaram.
 *
 * Restrições: só UMA thread produtora e UMA consumidora (podem ser a mesma).
 */

#include <stddef.h>
#include "rd/base/err.h"

typedef struct rd_ring rd_ring;

/* slots precisa ser potência de 2 (permite índice com máscara em vez de %). */
rd_err rd_ring_create(size_t slots, size_t slot_size, rd_ring **out);
void   rd_ring_destroy(rd_ring **ring);

/* --- Lado produtor ------------------------------------------------------ */

/* Devolve um slot livre com rd_ring_slot_size() bytes, ou NULL se cheio. */
void  *rd_ring_write_acquire(rd_ring *ring);
/* Publica o slot adquirido com `len` bytes úteis (len <= slot_size). */
rd_err rd_ring_write_commit(rd_ring *ring, size_t len);

/* --- Lado consumidor ---------------------------------------------------- */

/* Devolve o slot mais antigo e seu tamanho em *len, ou NULL se vazio. */
const void *rd_ring_read_acquire(rd_ring *ring, size_t *len);
/* Devolve o slot lido ao produtor. */
rd_err      rd_ring_read_release(rd_ring *ring);

/* --- Consultas (aproximadas se chamadas de outra thread) ----------------- */
size_t rd_ring_slot_size(const rd_ring *ring);
size_t rd_ring_capacity(const rd_ring *ring);
size_t rd_ring_count(const rd_ring *ring);

#endif /* RD_BASE_RING_H */
