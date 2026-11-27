#include "rd/history/recent.h"

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

static const char FORMAT_TAG[] = "r1";

void rd_recent_init(rd_recent_list *list)
{
    memset(list, 0, sizeof *list);
}

/* Campo aceitável no arquivo: cabe em cap (com '\0') e não tem caractere de
 * controle (TAB/CR/LF quebrariam o formato; os outros não têm uso legítimo).
 * Bytes >= 0x80 passam: são o UTF-8 de acentos (ex.: apelido "Escritório"). */
static bool field_ok(const char *s, size_t n, size_t cap, bool allow_empty)
{
    if (n >= cap || (n == 0 && !allow_empty)) {
        return false;
    }
    for (size_t i = 0; i < n; i++) {
        if ((unsigned char)s[i] < 0x20 || s[i] == 0x7F) {
            return false;
        }
    }
    return true;
}

/* Endereços comparados sem diferenciar maiúsculas (nomes de PC na rede não
 * diferenciam). Só ASCII: tolower() dependeria da locale. */
static bool host_equal(const char *a, const char *b)
{
    for (;; a++, b++) {
        unsigned char x = (unsigned char)*a, y = (unsigned char)*b;
        if (x >= 'A' && x <= 'Z') {
            x = (unsigned char)(x - 'A' + 'a');
        }
        if (y >= 'A' && y <= 'Z') {
            y = (unsigned char)(y - 'A' + 'a');
        }
        if (x != y) {
            return false;
        }
        if (x == '\0') {
            return true;
        }
    }
}

static long find_host(const rd_recent_list *list, const char *host)
{
    for (size_t i = 0; i < list->count; i++) {
        if (host_equal(list->e[i].host, host)) {
            return (long)i;
        }
    }
    return -1;
}

static void copy_field(char *dst, const char *src, size_t n)
{
    memcpy(dst, src, n);
    dst[n] = '\0';
}

/* Só dígitos, sem sinal, até 18 (cabe em int64 sem estourar). Não usamos
 * strtoll: ele aceita espaços/sinal e depende de errno para detectar erro. */
static bool parse_time(const char *s, size_t n, int64_t *out)
{
    if (n == 0 || n > 18) {
        return false;
    }
    int64_t v = 0;
    for (size_t i = 0; i < n; i++) {
        if (s[i] < '0' || s[i] > '9') {
            return false;
        }
        v = v * 10 + (s[i] - '0');
    }
    *out = v;
    return true;
}

/* Uma linha (sem o '\n'). Devolve false se malformada. */
static bool parse_line(const char *line, size_t len, rd_recent_entry *out)
{
    memset(out, 0, sizeof *out);   /* zera até o que sobra depois do '\0': nada de lixo da pilha */
    const char *f[5];
    size_t fl[5];
    size_t nf = 0;
    size_t start = 0;
    for (size_t i = 0; i <= len; i++) {
        if (i == len || line[i] == '\t') {
            if (nf == 5) {
                return false;   /* campos demais */
            }
            f[nf] = line + start;
            fl[nf] = i - start;
            nf++;
            start = i + 1;
        }
    }
    if (nf != 5 || fl[0] != sizeof FORMAT_TAG - 1 || memcmp(f[0], FORMAT_TAG, fl[0]) != 0) {
        return false;
    }
    if (!field_ok(f[1], fl[1], RD_RECENT_HOST_MAX, false) ||
        !field_ok(f[2], fl[2], RD_ID_STR_SIZE, true) ||
        !field_ok(f[4], fl[4], RD_RECENT_LABEL_MAX, true) ||
        !parse_time(f[3], fl[3], &out->last_used)) {
        return false;
    }
    copy_field(out->host, f[1], fl[1]);
    copy_field(out->id, f[2], fl[2]);
    copy_field(out->label, f[4], fl[4]);
    return true;
}

rd_err rd_recent_parse(rd_recent_list *list, const char *text, size_t len)
{
    if (list == NULL || (text == NULL && len != 0)) {
        return RD_ERR_INVALID_ARG;
    }
    rd_recent_init(list);
    size_t pos = 0;
    while (pos < len && list->count < RD_RECENT_MAX) {
        const char *nl = memchr(text + pos, '\n', len - pos);
        size_t end = nl != NULL ? (size_t)(nl - text) : len;
        size_t line_len = end - pos;
        if (line_len > 0 && text[pos + line_len - 1] == '\r') {
            line_len--;   /* arquivo editado no Bloco de Notas (CRLF) */
        }
        rd_recent_entry e;
        if (parse_line(text + pos, line_len, &e) && find_host(list, e.host) < 0) {
            list->e[list->count++] = e;
        }
        pos = end + 1;
    }
    return RD_OK;
}

rd_err rd_recent_serialize(const rd_recent_list *list, char *out, size_t cap, size_t *len)
{
    if (list == NULL || out == NULL || cap == 0 || len == NULL) {
        return RD_ERR_INVALID_ARG;
    }
    size_t used = 0;
    out[0] = '\0';
    for (size_t i = 0; i < list->count; i++) {
        const rd_recent_entry *e = &list->e[i];
        int n = snprintf(out + used, cap - used, "%s\t%s\t%s\t%lld\t%s\n", FORMAT_TAG, e->host,
                         e->id, (long long)e->last_used, e->label);
        if (n < 0 || (size_t)n >= cap - used) {
            out[used] = '\0';   /* não deixa uma linha pela metade */
            return RD_ERR_OVERFLOW;
        }
        used += (size_t)n;
    }
    *len = used;
    return RD_OK;
}

rd_err rd_recent_touch(rd_recent_list *list, const char *host, const char *id, int64_t now)
{
    if (list == NULL || host == NULL || now < 0) {
        return RD_ERR_INVALID_ARG;
    }
    const char *safe_id = id != NULL ? id : "";
    if (!field_ok(host, strlen(host), RD_RECENT_HOST_MAX, false) ||
        !field_ok(safe_id, strlen(safe_id), RD_ID_STR_SIZE, true)) {
        return RD_ERR_INVALID_ARG;
    }
    rd_recent_entry e;
    long at = find_host(list, host);
    size_t shift;   /* quantas entradas descem uma posição para abrir o topo */
    if (at >= 0) {
        e = list->e[at];                  /* mantém o apelido */
        shift = (size_t)at;
    } else {
        memset(&e, 0, sizeof e);
        shift = list->count < RD_RECENT_MAX ? list->count : RD_RECENT_MAX - 1;   /* cheia: a última sai */
        if (list->count < RD_RECENT_MAX) {
            list->count++;
        }
    }
    copy_field(e.host, host, strlen(host));   /* grafia mais recente que o usuário digitou */
    if (safe_id[0] != '\0') {
        copy_field(e.id, safe_id, strlen(safe_id));
    }
    e.last_used = now;
    memmove(&list->e[1], &list->e[0], shift * sizeof list->e[0]);
    list->e[0] = e;
    return RD_OK;
}

rd_err rd_recent_set_label(rd_recent_list *list, size_t index, const char *label)
{
    if (list == NULL || label == NULL || index >= list->count ||
        !field_ok(label, strlen(label), RD_RECENT_LABEL_MAX, true)) {
        return RD_ERR_INVALID_ARG;
    }
    copy_field(list->e[index].label, label, strlen(label));
    return RD_OK;
}

rd_err rd_recent_remove(rd_recent_list *list, size_t index)
{
    if (list == NULL || index >= list->count) {
        return RD_ERR_INVALID_ARG;
    }
    memmove(&list->e[index], &list->e[index + 1], (list->count - index - 1) * sizeof list->e[0]);
    list->count--;
    memset(&list->e[list->count], 0, sizeof list->e[0]);
    return RD_OK;
}
