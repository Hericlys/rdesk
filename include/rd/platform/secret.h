#ifndef RD_PLATFORM_SECRET_H
#define RD_PLATFORM_SECRET_H

/*
 * Proteção de segredos em repouso (a chave privada da identidade).
 *
 * No Windows usa DPAPI: o blob só pode ser aberto pelo MESMO usuário do
 * Windows nesta máquina. Copiar o arquivo para outro PC ou outra conta não
 * revela a chave. Não protege contra malware rodando como o próprio usuário.
 */

#include <stddef.h>
#include <stdint.h>

#include "rd/base/err.h"

/* Posse: *out é do chamador (free()). */
rd_err rd_secret_protect(const uint8_t *in, size_t len, uint8_t **out, size_t *out_len);

/* Posse: *out é do chamador, que deve liberar com rd_secret_free (zera antes). */
rd_err rd_secret_unprotect(const uint8_t *in, size_t len, uint8_t **out, size_t *out_len);

/* Apaga o conteúdo (sem o compilador "otimizar" a escrita fora), libera e zera *buf. */
void rd_secret_free(uint8_t **buf, size_t len);

#endif /* RD_PLATFORM_SECRET_H */
