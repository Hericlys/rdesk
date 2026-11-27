#ifndef RD_HISTORY_RECENT_H
#define RD_HISTORY_RECENT_H

/*
 * Conexões recentes: a lista de "acesso rápido" da tela principal.
 *
 * C puro e sem I/O (como o known_hosts): quem lê/grava o arquivo é a app.
 * Assim a lógica (ordem, limite, validação, formato) é testável sem Windows.
 *
 * Decisões:
 *  - Tamanho FIXO (struct com array de RD_RECENT_MAX): sem malloc, sem posse
 *    para controlar. 20 entradas cabem em poucos KB e a lista nunca cresce
 *    sem limite, mesmo com o arquivo adulterado.
 *  - Ordem MRU ("mais recente primeiro"): conectar de novo move para o topo.
 *  - SENHAS NUNCA SÃO GUARDADAS aqui: o arquivo é texto simples. Guardar só
 *    endereço, ID e um apelido não dá acesso a nada (o outro PC ainda pede
 *    aceite ou senha).
 *
 * Formato do arquivo (UTF-8, uma conexão por linha, campos separados por TAB):
 *     r1<TAB>endereço<TAB>ID<TAB>último uso (segundos Unix)<TAB>apelido
 * "r1" é a versão do formato: se ele mudar, linhas antigas são reconhecidas.
 */

#include <stddef.h>
#include <stdint.h>

#include "rd/base/err.h"
#include "rd/trust/known_hosts.h"   /* RD_ID_STR_SIZE */

enum {
    RD_RECENT_MAX = 20,
    RD_RECENT_HOST_MAX = 128,    /* bytes UTF-8 com o '\0' */
    RD_RECENT_LABEL_MAX = 64,    /* idem */
    RD_RECENT_MAX_FILE = 64 * 1024
};

typedef struct rd_recent_entry {
    char host[RD_RECENT_HOST_MAX];     /* IP ou nome digitado (nunca vazio) */
    char id[RD_ID_STR_SIZE];           /* ID confirmado do outro PC ("" se desconhecido) */
    char label[RD_RECENT_LABEL_MAX];   /* apelido opcional ("" = mostrar o endereço) */
    int64_t last_used;                 /* segundos desde 1970 (UTC) */
} rd_recent_entry;

typedef struct rd_recent_list {
    size_t count;
    rd_recent_entry e[RD_RECENT_MAX];  /* e[0] = a mais recente */
} rd_recent_list;

void rd_recent_init(rd_recent_list *list);

/* Carrega o texto do arquivo (substitui o conteúdo da lista). Linhas
 * malformadas são ignoradas; endereços repetidos ficam só na 1ª ocorrência. */
rd_err rd_recent_parse(rd_recent_list *list, const char *text, size_t len);

/* Escreve o texto em out (termina em '\0', não contado em *len).
 * RD_ERR_OVERFLOW se não couber em cap. */
rd_err rd_recent_serialize(const rd_recent_list *list, char *out, size_t cap, size_t *len);

/* Registra uma conexão bem-sucedida: move (ou insere) host para o topo,
 * mantendo o apelido. id pode ser NULL/"" (mantém o que já havia). Se a lista
 * está cheia, a mais antiga sai. host/id não podem ter TAB nem quebra de linha. */
rd_err rd_recent_touch(rd_recent_list *list, const char *host, const char *id, int64_t now);

/* Apelido da entrada index ("" apaga o apelido). */
rd_err rd_recent_set_label(rd_recent_list *list, size_t index, const char *label);

rd_err rd_recent_remove(rd_recent_list *list, size_t index);

#endif /* RD_HISTORY_RECENT_H */
