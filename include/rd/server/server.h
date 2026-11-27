#ifndef RD_SERVER_SERVER_H
#define RD_SERVER_SERVER_H

/*
 * rd_server: servidor de encontro (rendezvous) + retransmissão (relay).
 *
 * É uma biblioteca para poder rodar DENTRO dos testes (servidor real em
 * 127.0.0.1); o executável apps/rd_server/main.c só lê a linha de comando e
 * chama estas funções. Ver o protocolo em rd/proto/relay.h.
 *
 * Modelo de threads (simples de propósito, adequado a dezenas de sessões):
 *   - 1 thread aceita conexões;
 *   - 1 thread por conexão (plantão de host, pedido de viewer, atendimento);
 *   - cada retransmissão usa 2 threads, uma por sentido.
 * Para milhares de sessões o caminho é um loop de eventos (epoll/IOCP); a
 * interface pública não muda.
 */

#include <stddef.h>
#include <stdint.h>

#include "rd/base/err.h"
#include "rd/crypto/identity.h"

typedef struct rd_server rd_server;

/*
 * Começa a escutar em `port` (0.0.0.0). `id` é a chave do servidor no TLS do
 * canal de controle; é emprestada e precisa viver até rd_server_stop().
 * RD_ERR_BUSY se a porta está em uso. Posse: liberar com rd_server_stop().
 */
rd_err rd_server_start(uint16_t port, const rd_identity *id, rd_server **out);

/* Derruba todas as conexões, espera as threads e escreve NULL em *srv. */
void rd_server_stop(rd_server **srv);

/* Quantos hosts estão de plantão e quantas retransmissões estão ativas. */
void rd_server_stats(rd_server *srv, size_t *online, size_t *relays);

#endif /* RD_SERVER_SERVER_H */
