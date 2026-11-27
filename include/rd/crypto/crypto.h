#ifndef RD_CRYPTO_CRYPTO_H
#define RD_CRYPTO_CRYPTO_H

/*
 * Inicialização global da criptografia (mbedTLS + PSA).
 *
 * Chamar rd_crypto_init() UMA vez na thread principal, antes de criar
 * qualquer identidade ou conexão TLS, e rd_crypto_cleanup() no fim, depois
 * que todas as threads que usam TLS terminaram.
 */

#include "rd/base/err.h"

#include <stddef.h>

rd_err rd_crypto_init(void);
void   rd_crypto_cleanup(void);

/* Bytes aleatórios criptograficamente seguros (tokens, sal). Nunca use rand()
 * para isso: ele é previsível. Thread-safe depois do rd_crypto_init(). */
rd_err rd_crypto_random(void *buf, size_t len);

#endif /* RD_CRYPTO_CRYPTO_H */
