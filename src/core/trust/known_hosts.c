#include "rd/trust/known_hosts.h"

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct rd_kh_entry {
    uint8_t fp[RD_FP_SIZE];
    char addr[RD_KH_ADDR_MAX];
} rd_kh_entry;

struct rd_known_hosts {
    rd_kh_entry *items;   /* array dinâmico; dono: esta estrutura */
    size_t count, cap;
};

void rd_fp_to_id(const uint8_t fp[RD_FP_SIZE], char out[RD_ID_STR_SIZE])
{
    /* Base32 de Crockford: sem I, L, O, U (não se confundem com 1, 0 e V). */
    static const char ALPHA[] = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    uint32_t acc = 0;
    int bits = 0;
    size_t in = 0, o = 0;
    for (int ch = 0; ch < 16; ch++) {
        if (bits < 5) {
            acc = (acc << 8) | fp[in++];   /* 10 bytes = 80 bits = 16 símbolos */
            bits += 8;
        }
        bits -= 5;
        out[o++] = ALPHA[(acc >> bits) & 31u];
        if (ch % 4 == 3 && ch != 15) {
            out[o++] = '-';
        }
    }
    out[o] = '\0';
}

bool rd_id_normalize(const char *in, char out[RD_ID_STR_SIZE])
{
    if (in == NULL) {
        return false;
    }
    char sym[16];
    size_t n = 0;
    for (const char *p = in; *p != '\0'; p++) {
        char c = *p;
        if (c == '-' || c == ' ' || c == '\t') {
            continue;
        }
        if (c >= 'a' && c <= 'z') {
            c = (char)(c - 'a' + 'A');
        }
        /* Letras que o alfabeto não usa, trocadas pelo que a pessoa quis dizer. */
        if (c == 'O') {
            c = '0';
        } else if (c == 'I' || c == 'L') {
            c = '1';
        }
        bool ok = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z' && c != 'U');
        if (!ok || n == sizeof sym) {
            return false;   /* caractere inválido (ex.: '.' de um IP) ou longo demais: não é um ID */
        }
        sym[n++] = c;
    }
    if (n != sizeof sym) {
        return false;
    }
    size_t o = 0;
    for (size_t i = 0; i < n; i++) {
        out[o++] = sym[i];
        if (i % 4 == 3 && i != n - 1) {
            out[o++] = '-';
        }
    }
    out[o] = '\0';
    return true;
}

rd_err rd_known_hosts_create(rd_known_hosts **out)
{
    if (out == NULL) {
        return RD_ERR_INVALID_ARG;
    }
    *out = calloc(1, sizeof **out);
    return *out ? RD_OK : RD_ERR_NO_MEMORY;
}

void rd_known_hosts_destroy(rd_known_hosts **kh)
{
    if (kh != NULL && *kh != NULL) {
        free((*kh)->items);
        free(*kh);
        *kh = NULL;
    }
}

size_t rd_known_hosts_count(const rd_known_hosts *kh)
{
    return kh ? kh->count : 0;
}

static bool rd_addr_valid(const char *addr, size_t len)
{
    if (len == 0 || len >= RD_KH_ADDR_MAX) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        /* Sem espaço/controle: impede "injetar" uma linha nova no arquivo. */
        if (addr[i] <= ' ' || addr[i] > '~') {
            return false;
        }
    }
    return true;
}

static int rd_hex_val(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static rd_kh_entry *rd_kh_find_fp(const rd_known_hosts *kh, const uint8_t fp[RD_FP_SIZE])
{
    for (size_t i = 0; i < kh->count; i++) {
        if (memcmp(kh->items[i].fp, fp, RD_FP_SIZE) == 0) {
            return &kh->items[i];
        }
    }
    return NULL;
}

static rd_err rd_kh_push(rd_known_hosts *kh, const uint8_t fp[RD_FP_SIZE], const char *addr,
                         size_t addr_len)
{
    if (kh->count == kh->cap) {
        if (kh->cap >= RD_KH_MAX_ENTRIES) {
            return RD_ERR_FULL;
        }
        size_t cap = kh->cap ? kh->cap * 2 : 16;   /* crescimento geométrico: O(1) amortizado */
        rd_kh_entry *bigger = realloc(kh->items, cap * sizeof *bigger);
        if (bigger == NULL) {
            return RD_ERR_NO_MEMORY;
        }
        kh->items = bigger;
        kh->cap = cap;
    }
    rd_kh_entry *e = &kh->items[kh->count++];
    memcpy(e->fp, fp, RD_FP_SIZE);
    memcpy(e->addr, addr, addr_len);
    e->addr[addr_len] = '\0';
    return RD_OK;
}

/* Uma linha: 64 dígitos hex, um espaço, o endereço. */
static void rd_kh_parse_line(rd_known_hosts *kh, const char *p, size_t len)
{
    while (len > 0 && (p[len - 1] == '\r' || p[len - 1] == ' ' || p[len - 1] == '\t')) {
        len--;
    }
    if (len < RD_FP_SIZE * 2 + 2 || p[0] == '#' || p[RD_FP_SIZE * 2] != ' ') {
        return;
    }
    uint8_t fp[RD_FP_SIZE];
    for (size_t i = 0; i < RD_FP_SIZE; i++) {
        int hi = rd_hex_val(p[2 * i]), lo = rd_hex_val(p[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            return;
        }
        fp[i] = (uint8_t)(hi << 4 | lo);
    }
    const char *addr = p + RD_FP_SIZE * 2 + 1;
    size_t addr_len = len - (RD_FP_SIZE * 2 + 1);
    if (!rd_addr_valid(addr, addr_len) || rd_kh_find_fp(kh, fp) != NULL) {
        return;
    }
    rd_kh_push(kh, fp, addr, addr_len);   /* cheio: ignora o excedente */
}

rd_err rd_known_hosts_parse(rd_known_hosts *kh, const char *text, size_t len)
{
    if (kh == NULL || (text == NULL && len > 0) || len > RD_KH_MAX_FILE) {
        return RD_ERR_INVALID_ARG;
    }
    size_t start = 0;
    for (size_t i = 0; i <= len; i++) {
        if (i == len || text[i] == '\n') {
            rd_kh_parse_line(kh, text + start, i - start);
            start = i + 1;
        }
    }
    return RD_OK;
}

static const char RD_KH_HEADER[] =
    "# RDesk: computadores confiaveis (SHA-256 da chave publica + ultimo endereco)\n";

rd_err rd_known_hosts_serialize(const rd_known_hosts *kh, char **out, size_t *len)
{
    if (kh == NULL || out == NULL || len == NULL) {
        return RD_ERR_INVALID_ARG;
    }
    *out = NULL;
    const size_t line_max = RD_FP_SIZE * 2 + 1 + RD_KH_ADDR_MAX + 1;
    size_t cap = sizeof RD_KH_HEADER + kh->count * line_max;   /* tamanho exato máximo: 1 malloc */
    char *buf = malloc(cap);
    if (buf == NULL) {
        return RD_ERR_NO_MEMORY;
    }
    size_t used = sizeof RD_KH_HEADER - 1;
    memcpy(buf, RD_KH_HEADER, used);
    static const char HEX[] = "0123456789abcdef";
    for (size_t i = 0; i < kh->count; i++) {
        const rd_kh_entry *e = &kh->items[i];
        for (size_t b = 0; b < RD_FP_SIZE; b++) {
            buf[used++] = HEX[e->fp[b] >> 4];
            buf[used++] = HEX[e->fp[b] & 15u];
        }
        buf[used++] = ' ';
        size_t al = strlen(e->addr);
        memcpy(buf + used, e->addr, al);
        used += al;
        buf[used++] = '\n';
    }
    buf[used] = '\0';
    *out = buf;
    *len = used;
    return RD_OK;
}

rd_trust_state rd_known_hosts_check(const rd_known_hosts *kh, const char *addr,
                                    const uint8_t fp[RD_FP_SIZE])
{
    if (kh == NULL || addr == NULL || fp == NULL) {
        return RD_TRUST_NEW;
    }
    /* Chave conhecida vale em qualquer endereço: o IP muda (DHCP), a chave não. */
    if (rd_kh_find_fp(kh, fp) != NULL) {
        return RD_TRUST_KNOWN;
    }
    for (size_t i = 0; i < kh->count; i++) {
        if (strcmp(kh->items[i].addr, addr) == 0) {
            return RD_TRUST_CHANGED;
        }
    }
    return RD_TRUST_NEW;
}

rd_err rd_known_hosts_trust(rd_known_hosts *kh, const char *addr, const uint8_t fp[RD_FP_SIZE])
{
    if (kh == NULL || addr == NULL || fp == NULL) {
        return RD_ERR_INVALID_ARG;
    }
    size_t addr_len = strlen(addr);
    if (!rd_addr_valid(addr, addr_len)) {
        return RD_ERR_INVALID_ARG;
    }
    /* Remove a chave antiga deste endereço (o usuário aceitou a troca). */
    size_t w = 0;
    for (size_t i = 0; i < kh->count; i++) {
        bool same_addr = strcmp(kh->items[i].addr, addr) == 0;
        bool same_fp = memcmp(kh->items[i].fp, fp, RD_FP_SIZE) == 0;
        if (!same_addr || same_fp) {
            kh->items[w++] = kh->items[i];
        }
    }
    kh->count = w;

    rd_kh_entry *e = rd_kh_find_fp(kh, fp);
    if (e != NULL) {
        memcpy(e->addr, addr, addr_len + 1);   /* mesma chave, endereço novo */
        return RD_OK;
    }
    return rd_kh_push(kh, fp, addr, addr_len);
}
