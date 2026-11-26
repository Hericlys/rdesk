#ifndef RD_PLATFORM_NET_H
#define RD_PLATFORM_NET_H

/*
 * Sockets TCP bloqueantes (M1). No M4 o loop de eventos (IOCP/epoll) entra
 * atrás desta mesma ideia de interface.
 *
 * Concorrência: um socket conectado aceita UMA thread enviando e UMA
 * recebendo ao mesmo tempo. Dois remetentes precisam de um mutex externo.
 * rd_net_shutdown() pode ser chamado de outra thread para destravar um
 * recv bloqueado; rd_net_close() só pelo dono, depois do join das threads.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "rd/base/err.h"

typedef struct rd_socket rd_socket;

enum { RD_NET_ADDR_MAX = 64 };   /* cabe "255.255.255.255:65535" e IPv6 */

rd_err rd_net_init(void);        /* chamar uma vez no início do processo */
void   rd_net_cleanup(void);

rd_err rd_net_listen(uint16_t port, rd_socket **out);
/* Espera até timeout_ms; RD_ERR_TIMEOUT se ninguém conectou. peer recebe o IP. */
rd_err rd_net_accept(rd_socket *listener, uint32_t timeout_ms, rd_socket **out,
                     char peer[RD_NET_ADDR_MAX]);
/* RD_ERR_TIMEOUT: sem resposta (firewall descartando, IP errado, PC desligado).
 * RD_ERR_NOT_FOUND: o PC respondeu "recusado" (nada escutando na porta). */
rd_err rd_net_connect(const char *host, uint16_t port, uint32_t timeout_ms, rd_socket **out);

rd_err rd_net_send_all(rd_socket *s, const void *buf, size_t len);
/* Lê exatamente len bytes; RD_ERR_CLOSED se o outro lado fechou. */
rd_err rd_net_recv_all(rd_socket *s, void *buf, size_t len);
/* 0 = sem limite. */
rd_err rd_net_set_recv_timeout(rd_socket *s, uint32_t timeout_ms);

/* --- Modo não bloqueante (usado pela camada TLS) ---------------------------
 * Com o socket não bloqueante, send/recv nunca travam: devolvem
 * RD_ERR_WOULD_BLOCK e quem chama espera com rd_net_wait(). Assim a camada
 * TLS consegue soltar o lock enquanto espera dados (ver crypto/tls.c). */
rd_err rd_net_set_nonblocking(rd_socket *s, bool on);
/* Envia até len bytes; *sent = quantos foram. RD_ERR_WOULD_BLOCK se nada coube. */
rd_err rd_net_send_some(rd_socket *s, const void *buf, size_t len, size_t *sent);
/* Recebe até len bytes; *got > 0 em RD_OK. RD_ERR_CLOSED se o outro lado fechou. */
rd_err rd_net_recv_some(rd_socket *s, void *buf, size_t len, size_t *got);
/* Espera o socket ficar legível (ou gravável, se want_write) por até timeout_ms.
 * RD_OK = pronto (ou com erro pendente, que o próximo send/recv revela). */
rd_err rd_net_wait(rd_socket *s, bool want_write, uint32_t timeout_ms);

void rd_net_shutdown(rd_socket *s);   /* seguro entre threads */
void rd_net_close(rd_socket **s);     /* libera e zera *s */

/* Lista os IPv4 desta máquina ("192.168.0.10, 10.0.0.5"), sem loopback. */
rd_err rd_net_local_addresses(char *buf, size_t cap);

#endif /* RD_PLATFORM_NET_H */
