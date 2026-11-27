/*
 * rd_server: executável do servidor de encontro + retransmissão (M4).
 *
 *   rd_server [--port 47080] [--identity rd_server_identity.bin] [--verbose]
 *
 * Só C padrão aqui (signal, printf): a parte de SO fica nas camadas de baixo,
 * então este arquivo compila igual no Linux quando a plataforma POSIX existir.
 */

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "rd/base/log.h"
#include "rd/crypto/crypto.h"
#include "rd/crypto/identity.h"
#include "rd/platform/net.h"
#include "rd/platform/thread.h"
#include "rd/proto/relay.h"
#include "rd/server/server.h"
#include "rd/trust/known_hosts.h"

/* Ctrl+C / SIGTERM (ex.: "docker stop"): o handler só liga uma flag; o
 * desligamento de verdade acontece no laço principal. Dentro de um handler de
 * sinal quase nada é seguro de chamar, e escrever num volatile sig_atomic_t é. */
static volatile sig_atomic_t g_quit = 0;

static void on_signal(int sig)
{
    (void)sig;
    g_quit = 1;
}

static void usage(void)
{
    fprintf(stderr, "uso: rd_server [--port N] [--identity arquivo] [--verbose]\n");
}

int main(int argc, char **argv)
{
    unsigned long port = RD_RELAY_PORT;
    const char *id_path = "rd_server_identity.bin";
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            char *end = NULL;
            port = strtoul(argv[++i], &end, 10);
            if (end == NULL || *end != '\0' || port == 0 || port > 65535) {
                usage();
                return 2;
            }
        } else if (strcmp(argv[i], "--identity") == 0 && i + 1 < argc) {
            id_path = argv[++i];
        } else if (strcmp(argv[i], "--verbose") == 0) {
            rd_log_set_level(RD_LOG_DEBUG);
        } else {
            usage();
            return 2;
        }
    }
    if (rd_log_get_level() > RD_LOG_INFO) {
        rd_log_set_level(RD_LOG_INFO);
    }

    if (rd_net_init() != RD_OK || rd_crypto_init() != RD_OK) {
        fprintf(stderr, "falha ao inicializar rede/criptografia\n");
        return 1;
    }
    rd_identity *id = NULL;
    rd_err err = rd_identity_load_or_create(id_path, &id);
    if (err != RD_OK) {
        fprintf(stderr, "não foi possível abrir/criar a identidade '%s': %s\n", id_path, rd_err_str(err));
        return 1;
    }
    uint8_t fp[RD_FP_SIZE];
    char sid[RD_ID_STR_SIZE];
    rd_identity_fingerprint(id, fp);
    rd_fp_to_id(fp, sid);

    rd_server *srv = NULL;
    if ((err = rd_server_start((uint16_t)port, id, &srv)) != RD_OK) {
        fprintf(stderr, "não foi possível escutar na porta %lu: %s\n", port, rd_err_str(err));
        rd_identity_destroy(&id);
        return 1;
    }
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    printf("rd_server escutando na porta %lu (ID do servidor %s). Ctrl+C para sair.\n", port, sid);
    fflush(stdout);

    uint64_t next_stats = rd_time_ms() + 60000;
    while (!g_quit) {
        rd_sleep_ms(200);
        if (rd_time_ms() >= next_stats) {
            size_t online = 0, relays = 0;
            rd_server_stats(srv, &online, &relays);
            rd_log_write(RD_LOG_INFO, "server", "stats: %zu online, %zu relays", online, relays);
            next_stats += 60000;
        }
    }
    printf("encerrando...\n");
    rd_server_stop(&srv);
    rd_identity_destroy(&id);
    rd_crypto_cleanup();
    rd_net_cleanup();
    return 0;
}
