#ifndef RD_BASE_BYTES_H
#define RD_BASE_BYTES_H

/*
 * Serialização binária little-endian, byte a byte.
 *
 * Por que não fazer memcpy de uma struct direto no socket?
 *   - padding entre campos muda de compilador para compilador;
 *   - a ordem dos bytes (endianness) muda de CPU para CPU;
 *   - ler um uint32_t de um endereço desalinhado é UB em C.
 * Montar cada inteiro com shifts é portável, sem UB, e o compilador transforma
 * isso em um único load/store em x86/ARM com otimização ligada.
 *
 * Tudo aqui é `static inline`: são funções minúsculas no caminho quente; o
 * inline evita custo de chamada e, ao contrário de macros, tem checagem de tipos
 * e avalia cada argumento uma única vez.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* --- Primitivas sem checagem de limites (o chamador garante espaço) ------ */

static inline void rd_put_u16le(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >> 8);
}

static inline void rd_put_u32le(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static inline void rd_put_u64le(uint8_t *p, uint64_t v)
{
    rd_put_u32le(p, (uint32_t)v);
    rd_put_u32le(p + 4, (uint32_t)(v >> 32));
}

static inline uint16_t rd_get_u16le(const uint8_t *p)
{
    return (uint16_t)(p[0] | (p[1] << 8));
}

static inline uint32_t rd_get_u32le(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint64_t rd_get_u64le(const uint8_t *p)
{
    return (uint64_t)rd_get_u32le(p) | ((uint64_t)rd_get_u32le(p + 4) << 32);
}

/* --- Cursores com checagem de limites e "erro pegajoso" -----------------
 *
 * Em vez de checar o retorno de cada put/get, o cursor marca `failed` na
 * primeira operação que não cabe e passa a ignorar as seguintes. O chamador
 * checa uma única vez no final. Isso deixa o código de parsing linear e
 * impossibilita ler/escrever fora do buffer mesmo se uma checagem for esquecida.
 *
 * Posse: os cursores NÃO são donos da memória; apenas a referenciam.
 */

typedef struct rd_writer {
    uint8_t *buf;
    size_t cap;
    size_t pos;
    bool failed;
} rd_writer;

typedef struct rd_reader {
    const uint8_t *buf;
    size_t len;
    size_t pos;
    bool failed;
} rd_reader;

static inline rd_writer rd_writer_init(uint8_t *buf, size_t cap)
{
    return (rd_writer){ .buf = buf, .cap = cap, .pos = 0, .failed = false };
}

static inline rd_reader rd_reader_init(const uint8_t *buf, size_t len)
{
    return (rd_reader){ .buf = buf, .len = len, .pos = 0, .failed = false };
}

/* Reserva n bytes; devolve NULL (e marca falha) se não couber. */
static inline uint8_t *rd_writer_take(rd_writer *w, size_t n)
{
    if (w->failed || n > w->cap - w->pos) { /* forma sem overflow de pos+n > cap */
        w->failed = true;
        return NULL;
    }
    uint8_t *p = w->buf + w->pos;
    w->pos += n;
    return p;
}

static inline const uint8_t *rd_reader_take(rd_reader *r, size_t n)
{
    if (r->failed || n > r->len - r->pos) {
        r->failed = true;
        return NULL;
    }
    const uint8_t *p = r->buf + r->pos;
    r->pos += n;
    return p;
}

static inline void rd_write_u8(rd_writer *w, uint8_t v)
{
    uint8_t *p = rd_writer_take(w, 1);
    if (p) { p[0] = v; }
}

static inline void rd_write_u16(rd_writer *w, uint16_t v)
{
    uint8_t *p = rd_writer_take(w, 2);
    if (p) { rd_put_u16le(p, v); }
}

static inline void rd_write_u32(rd_writer *w, uint32_t v)
{
    uint8_t *p = rd_writer_take(w, 4);
    if (p) { rd_put_u32le(p, v); }
}

static inline void rd_write_u64(rd_writer *w, uint64_t v)
{
    uint8_t *p = rd_writer_take(w, 8);
    if (p) { rd_put_u64le(p, v); }
}

/* Em falha, as leituras retornam 0; o valor só é confiável se !r->failed. */
static inline uint8_t rd_read_u8(rd_reader *r)
{
    const uint8_t *p = rd_reader_take(r, 1);
    return p ? p[0] : 0u;
}

static inline uint16_t rd_read_u16(rd_reader *r)
{
    const uint8_t *p = rd_reader_take(r, 2);
    return p ? rd_get_u16le(p) : 0u;
}

static inline uint32_t rd_read_u32(rd_reader *r)
{
    const uint8_t *p = rd_reader_take(r, 4);
    return p ? rd_get_u32le(p) : 0u;
}

static inline uint64_t rd_read_u64(rd_reader *r)
{
    const uint8_t *p = rd_reader_take(r, 8);
    return p ? rd_get_u64le(p) : 0u;
}

#endif /* RD_BASE_BYTES_H */
