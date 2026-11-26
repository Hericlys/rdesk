#ifndef RD_CRYPTO_TLS_H
#define RD_CRYPTO_TLS_H

/*
 * Conexão TLS 1.3 sobre um rd_socket, com autenticação MÚTUA por chave.
 *
 * Os dois lados apresentam um certificado autoassinado gerado da própria
 * identidade. Não existe autoridade certificadora: quem decide se a chave do
 * outro lado é confiável é a camada de cima (TOFU no viewer, consentimento
 * com o ID no host), usando rd_tls_peer_fingerprint().
 *
 * Só TLS 1.3 (sem fallback para 1.2): cifras AEAD modernas, sigilo futuro
 * (ECDHE) obrigatório e o certificado já vai cifrado no handshake.
 *
 * Threads: depois do handshake, UMA thread pode receber enquanto OUTRAS
 * enviam (os envios são serializados por um lock interno). rd_tls_shutdown()
 * pode ser chamado de qualquer thread para destravar quem estiver esperando.
 */

#include <stddef.h>
#include <stdint.h>

#include "rd/base/err.h"
#include "rd/crypto/identity.h"
#include "rd/platform/net.h"

typedef struct rd_tls rd_tls;

typedef enum rd_tls_role { RD_TLS_SERVER, RD_TLS_CLIENT } rd_tls_role;

/*
 * Cria a conexão (ainda sem handshake). Assume a posse de *sock SEMPRE (em
 * sucesso ou erro) e escreve NULL nele. `id` precisa viver mais que a conexão.
 * Separado do handshake para a camada de cima publicar o ponteiro antes e
 * poder cancelar um handshake lento com rd_tls_shutdown().
 */
rd_err rd_tls_create(rd_socket **sock, const rd_identity *id, rd_tls_role role, rd_tls **out);

/* Faz o handshake (bloqueia até timeout_ms). RD_ERR_CRYPTO se falhar a
 * negociação ou se o outro lado não apresentar certificado. */
rd_err rd_tls_handshake(rd_tls *t, uint32_t timeout_ms);

/* Válido após o handshake: SHA-256 da chave pública do outro lado. */
void rd_tls_peer_fingerprint(const rd_tls *t, uint8_t out[RD_FP_SIZE]);

rd_err rd_tls_send_all(rd_tls *t, const void *buf, size_t len);
/* Lê exatamente len bytes. timeout_ms = 0: sem limite. */
rd_err rd_tls_recv_all(rd_tls *t, void *buf, size_t len, uint32_t timeout_ms);

void rd_tls_shutdown(rd_tls *t);   /* seguro entre threads; não libera nada */
void rd_tls_close(rd_tls **t);     /* só o dono, depois do join das threads */

#endif /* RD_CRYPTO_TLS_H */
