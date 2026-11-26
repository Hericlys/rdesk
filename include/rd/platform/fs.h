#ifndef RD_PLATFORM_FS_H
#define RD_PLATFORM_FS_H

/*
 * Arquivos de configuração do usuário (identidade, hosts confiáveis).
 *
 * Caminhos são sempre UTF-8 nesta interface. No Windows eles viram UTF-16
 * por dentro (APIs "W"): fopen() com UTF-8 falharia para usuários com
 * acento no nome da conta (ex.: "João"), algo comum no Brasil.
 */

#include <stddef.h>
#include <stdint.h>

#include "rd/base/err.h"

enum { RD_PATH_MAX = 1024 };

/* Pasta de dados do RDesk (%LOCALAPPDATA%\RDesk), criada se não existir. */
rd_err rd_fs_app_dir(char *buf, size_t cap);

/* Lê o arquivo inteiro. RD_ERR_NOT_FOUND se não existe; RD_ERR_OVERFLOW se
 * passa de max_len. Posse: *data é do chamador (free()); vale NULL em erro. */
rd_err rd_fs_read_file(const char *path, size_t max_len, uint8_t **data, size_t *len);

/* Grava de forma atômica: escreve "<path>.tmp" e renomeia por cima. Se o
 * programa cair no meio, o arquivo antigo continua intacto (nunca meio escrito). */
rd_err rd_fs_write_file(const char *path, const void *data, size_t len);

/* Remove o arquivo (ok se já não existir). Usado pelos testes. */
rd_err rd_fs_remove(const char *path);

#endif /* RD_PLATFORM_FS_H */
