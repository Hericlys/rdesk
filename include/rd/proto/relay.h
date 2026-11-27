#ifndef RD_PROTO_RELAY_H
#define RD_PROTO_RELAY_H

/*
 * Protocolo entre o RDesk e o servidor de encontro/retransmissão (M4).
 *
 * O servidor NÃO participa da sessão: ele só apresenta os dois PCs e depois
 * emenda as conexões, repassando bytes. A sessão (TLS 1.3 de ponta a ponta,
 * HELLO, vídeo...) passa por dentro, igual à rede local. O servidor vê apenas
 * bytes cifrados.
 *
 * Toda conexão com o servidor começa com um PREÂMBULO de 6 bytes:
 *     "RDRL" | u8 versão | u8 tipo
 * e o tipo diz o que vem depois:
 *
 *  CONTROL (host de plantão): TLS 1.3 com o servidor. O servidor descobre o
 *      ID do host pela CHAVE do certificado (ninguém consegue se cadastrar com
 *      o ID de outro). Dentro do TLS trafegam mensagens curtas:
 *          u8 tipo | u16 tamanho | payload
 *      REGISTERED (servidor -> host): cadastro feito; traz o ID e o endereço
 *          público do host visto pelo servidor.
 *      INCOMING (servidor -> host): "alguém quer conectar": token + endereço
 *          de quem pediu. O host abre uma conexão ACCEPT com esse token.
 *      PING/PONG: mantém a conexão viva (proxies e roteadores derrubam
 *          conexões paradas).
 *
 *  CONNECT (viewer): seguido do ID de destino (19 bytes ASCII). O servidor
 *      responde 1 byte de status quando o host atendeu (ou não). Com OK, daí
 *      em diante a conexão é um "cano" direto até o host.
 *
 *  ACCEPT (host, ao receber INCOMING): seguido do token (16 bytes). O
 *      servidor responde 1 byte de status e emenda com o viewer que esperava.
 *
 * O token é aleatório (128 bits) e só viaja pelo canal de controle cifrado:
 * só o host verdadeiro sabe qual token atender.
 * Tudo little-endian, montado byte a byte (regra do projeto).
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "rd/base/err.h"
#include "rd/trust/known_hosts.h"   /* RD_ID_STR_SIZE */

enum {
    RD_RELAY_PORT = 47080,
    RD_RELAY_VERSION = 1,
    RD_RELAY_PREAMBLE_SIZE = 6,
    RD_RELAY_TOKEN_SIZE = 16,
    RD_RELAY_ID_LEN = RD_ID_STR_SIZE - 1,   /* 19: "XXXX-XXXX-XXXX-XXXX" sem o '\0' */
    RD_RELAY_ADDR_MAX = 64,                 /* endereço "ip:porta" com o '\0' */
    RD_RELAY_CTRL_HEADER = 3,
    RD_RELAY_CTRL_MAX = 128,                /* payload máximo de uma mensagem de controle */
    RD_RELAY_CONNECT_SIZE = RD_RELAY_PREAMBLE_SIZE + RD_RELAY_ID_LEN,
    RD_RELAY_ACCEPT_SIZE = RD_RELAY_PREAMBLE_SIZE + RD_RELAY_TOKEN_SIZE
};

typedef enum rd_relay_kind {
    RD_RELAY_KIND_CONTROL = 1,
    RD_RELAY_KIND_CONNECT = 2,
    RD_RELAY_KIND_ACCEPT = 3
} rd_relay_kind;

/* Resposta de 1 byte a CONNECT/ACCEPT. */
typedef enum rd_relay_status {
    RD_RELAY_OK = 0,
    RD_RELAY_OFFLINE = 1,       /* o ID não está conectado ao servidor */
    RD_RELAY_NO_ANSWER = 2,     /* o host não atendeu a tempo */
    RD_RELAY_BAD_REQUEST = 3,   /* ID/token inválido ou expirado */
    RD_RELAY_FULL = 4           /* servidor no limite de conexões */
} rd_relay_status;

typedef enum rd_relay_msg {
    RD_RELAY_MSG_REGISTERED = 1,
    RD_RELAY_MSG_INCOMING = 2,
    RD_RELAY_MSG_PING = 3,
    RD_RELAY_MSG_PONG = 4
} rd_relay_msg;

void   rd_relay_write_preamble(rd_relay_kind kind, uint8_t out[RD_RELAY_PREAMBLE_SIZE]);
/* RD_ERR_PROTOCOL se não começa com "RDRL", versão diferente ou tipo desconhecido. */
rd_err rd_relay_read_preamble(const uint8_t in[RD_RELAY_PREAMBLE_SIZE], rd_relay_kind *kind);

/* CONNECT completo (preâmbulo + ID). id já na forma canônica. */
rd_err rd_relay_write_connect(const char *id, uint8_t out[RD_RELAY_CONNECT_SIZE]);
/* Lê os 19 bytes de ID que seguem o preâmbulo e valida o formato. */
rd_err rd_relay_read_id(const uint8_t in[RD_RELAY_ID_LEN], char id[RD_ID_STR_SIZE]);

void rd_relay_write_accept(const uint8_t token[RD_RELAY_TOKEN_SIZE], uint8_t out[RD_RELAY_ACCEPT_SIZE]);

/* --- Mensagens do canal de controle ---------------------------------------- */

/* Monta tipo + tamanho + payload em out. */
rd_err rd_relay_write_ctrl(rd_relay_msg type, const uint8_t *payload, size_t len, uint8_t *out,
                           size_t cap, size_t *out_len);
/* RD_ERR_PROTOCOL se o tamanho passa de RD_RELAY_CTRL_MAX. */
rd_err rd_relay_read_ctrl_header(const uint8_t in[RD_RELAY_CTRL_HEADER], uint8_t *type, size_t *len);

/* Payloads de REGISTERED (id + endereço) e INCOMING (token + endereço). */
rd_err rd_relay_pack_registered(const char *id, const char *addr, uint8_t *out, size_t cap,
                                size_t *len);
rd_err rd_relay_unpack_registered(const uint8_t *in, size_t len, char id[RD_ID_STR_SIZE],
                                  char addr[RD_RELAY_ADDR_MAX]);
rd_err rd_relay_pack_incoming(const uint8_t token[RD_RELAY_TOKEN_SIZE], const char *addr,
                              uint8_t *out, size_t cap, size_t *len);
rd_err rd_relay_unpack_incoming(const uint8_t *in, size_t len, uint8_t token[RD_RELAY_TOKEN_SIZE],
                                char addr[RD_RELAY_ADDR_MAX]);

#endif /* RD_PROTO_RELAY_H */
