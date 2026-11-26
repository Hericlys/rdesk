#ifndef RD_SESSION_MSG_IO_H
#define RD_SESSION_MSG_IO_H

/* Header PRIVADO da camada de sessão: leitura de mensagens completas (sobre TLS). */

#include <stddef.h>
#include <stdint.h>

#include "rd/base/err.h"
#include "rd/crypto/tls.h"
#include "rd/proto/proto.h"

/* Lê cabeçalho + payload num buffer fixo; payload maior que cap => RD_ERR_PROTOCOL
 * (o lado host só espera mensagens pequenas: limite curto = menos superfície de ataque).
 * timeout_ms = 0: sem limite. */
rd_err rd_msg_recv(rd_tls *t, rd_msg_header *hdr, uint8_t *buf, size_t cap, uint32_t timeout_ms);

/* Igual, mas cresce *buf (realloc) até RD_PROTO_MAX_PAYLOAD. Posse de *buf:
 * continua do chamador, que libera com free() no final. */
rd_err rd_msg_recv_grow(rd_tls *t, rd_msg_header *hdr, uint8_t **buf, size_t *cap);

#endif /* RD_SESSION_MSG_IO_H */
