#ifndef RD_CRYPTO_INTERNAL_H
#define RD_CRYPTO_INTERNAL_H

/* Header PRIVADO da camada crypto: compartilhado entre identity.c e tls.c.
 * É o único lugar (junto com os .c) que conhece tipos do mbedTLS: a camada
 * de sessão e a UI só veem os tipos opacos de rd/crypto/. */

#include <stddef.h>
#include <stdint.h>

#include "mbedtls/pk.h"
#include "rd/crypto/identity.h"

/* DER da chave privada e do certificado autoassinado (buffers internos da
 * identidade; válidos enquanto ela viver). */
void rd_identity_key_der(const rd_identity *id, const uint8_t **der, size_t *len);
void rd_identity_crt_der(const rd_identity *id, const uint8_t **der, size_t *len);

/* SHA-256 da chave pública no formato SubjectPublicKeyInfo (DER). */
rd_err rd_pk_fingerprint(const mbedtls_pk_context *pk, uint8_t out[RD_FP_SIZE]);

#endif /* RD_CRYPTO_INTERNAL_H */
