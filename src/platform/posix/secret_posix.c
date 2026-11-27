/*
 * Segredos em repouso no Linux.
 *
 * O Linux não tem um equivalente da DPAPI do Windows que funcione num
 * servidor sem ninguém logado (o "chaveiro" do GNOME/KDE precisa de sessão
 * gráfica e senha do usuário). Por isso aqui a proteção é a PERMISSÃO DO
 * ARQUIVO: fs_posix.c grava tudo com 0600 e o servidor roda com um usuário
 * próprio, sem login. Quem não é esse usuário (nem root) não abre o arquivo.
 *
 * É o mesmo modelo das chaves do OpenSSH (/etc/ssh/ssh_host_*_key) e dos
 * certificados do Let's Encrypt. O que isso NÃO protege: root e backups do
 * disco que copiem o arquivo; trate o arquivo como a chave do servidor.
 *
 * O blob ganha um cabeçalho "RDP1" para que um arquivo DPAPI copiado do
 * Windows (ou lixo) seja recusado com erro claro em vez de ser lido como chave.
 */

#include "rd/platform/secret.h"

#include <stdlib.h>
#include <string.h>

static const uint8_t RD_SECRET_MAGIC[4] = { 'R', 'D', 'P', '1' };

rd_err rd_secret_protect(const uint8_t *in, size_t len, uint8_t **out, size_t *out_len)
{
    if (in == NULL || out == NULL || out_len == NULL || len > SIZE_MAX - sizeof RD_SECRET_MAGIC) {
        return RD_ERR_INVALID_ARG;
    }
    *out = NULL;
    uint8_t *buf = malloc(sizeof RD_SECRET_MAGIC + len);
    if (buf == NULL) {
        return RD_ERR_NO_MEMORY;
    }
    memcpy(buf, RD_SECRET_MAGIC, sizeof RD_SECRET_MAGIC);
    memcpy(buf + sizeof RD_SECRET_MAGIC, in, len);
    *out = buf;
    *out_len = sizeof RD_SECRET_MAGIC + len;
    return RD_OK;
}

rd_err rd_secret_unprotect(const uint8_t *in, size_t len, uint8_t **out, size_t *out_len)
{
    if (in == NULL || out == NULL || out_len == NULL) {
        return RD_ERR_INVALID_ARG;
    }
    *out = NULL;
    if (len <= sizeof RD_SECRET_MAGIC || memcmp(in, RD_SECRET_MAGIC, sizeof RD_SECRET_MAGIC) != 0) {
        return RD_ERR_CRYPTO;   /* não é um arquivo nosso (ou veio do Windows) */
    }
    size_t plain_len = len - sizeof RD_SECRET_MAGIC;
    uint8_t *buf = malloc(plain_len);
    if (buf == NULL) {
        return RD_ERR_NO_MEMORY;
    }
    memcpy(buf, in + sizeof RD_SECRET_MAGIC, plain_len);
    *out = buf;
    *out_len = plain_len;
    return RD_OK;
}

/* Escrita por um ponteiro volatile: o compilador não pode remover o memset
 * "inútil" antes do free (sem isso, otimizações apagam a limpeza da chave). */
void rd_secret_free(uint8_t **buf, size_t len)
{
    if (buf != NULL && *buf != NULL) {
        volatile uint8_t *p = *buf;
        for (size_t i = 0; i < len; i++) {
            p[i] = 0;
        }
        free(*buf);
        *buf = NULL;
    }
}
