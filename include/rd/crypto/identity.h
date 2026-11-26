#ifndef RD_CRYPTO_IDENTITY_H
#define RD_CRYPTO_IDENTITY_H

/*
 * Identidade desta instalação: um par de chaves ECDSA P-256.
 *
 * Por que P-256 e não Ed25519 (como dizia o rascunho da arquitetura)? O
 * mbedTLS 3.6 não suporta Ed25519 em certificados/TLS. P-256 com ECDSA é
 * igualmente seguro para este uso (~128 bits) e é suportado no TLS 1.3 pelo
 * mbedTLS, então evitamos uma segunda biblioteca de criptografia.
 *
 * A chave privada nunca sai deste módulo nem da camada TLS. No disco ela fica
 * protegida pela DPAPI (rd/platform/secret.h).
 *
 * Thread safety: depois de criada, a identidade é só leitura e pode ser usada
 * por várias conexões ao mesmo tempo (cada conexão faz sua própria cópia
 * interna da chave).
 */

#include <stddef.h>
#include <stdint.h>

#include "rd/base/err.h"
#include "rd/trust/known_hosts.h"   /* RD_FP_SIZE, rd_fp_to_id */

typedef struct rd_identity rd_identity;

/* Gera uma identidade nova só em memória (testes). Posse: rd_identity_destroy(). */
rd_err rd_identity_generate(rd_identity **out);

/* Carrega a identidade do arquivo (protegido por DPAPI) ou, se não existir,
 * gera uma nova e grava. RD_ERR_CRYPTO se o arquivo existe mas não abre
 * (outro usuário do Windows, arquivo corrompido): NÃO sobrescrevemos, para não
 * trocar a identidade do PC silenciosamente. */
rd_err rd_identity_load_or_create(const char *path, rd_identity **out);

void rd_identity_fingerprint(const rd_identity *id, uint8_t out[RD_FP_SIZE]);

/* Zera a chave da memória, libera e escreve NULL em *id. */
void rd_identity_destroy(rd_identity **id);

#endif /* RD_CRYPTO_IDENTITY_H */
