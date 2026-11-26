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

rd_err rd_crypto_init(void);
void   rd_crypto_cleanup(void);

#endif /* RD_CRYPTO_CRYPTO_H */
