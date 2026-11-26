#include "rd/crypto/tls.h"

#include <stdatomic.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "crypto_internal.h"
#include "mbedtls/net_sockets.h"   /* só as constantes MBEDTLS_ERR_NET_* */
#include "mbedtls/psa_util.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"
#include "rd/platform/thread.h"

enum {
    RD_TLS_WAIT_SLICE_MS = 500,       /* acorda para notar rd_tls_shutdown() */
    RD_TLS_SEND_STALL_MS = 15000      /* envio sem progresso por 15 s = conexão morta */
};

/*
 * Estratégia de concorrência
 * --------------------------
 * O contexto do mbedTLS NÃO é thread-safe, mas a sessão precisa de uma thread
 * recebendo enquanto outra envia. Solução:
 *
 *  - `lock` protege toda chamada ao contexto `ssl`;
 *  - o socket é NÃO bloqueante: quando falta dado, mbedtls_ssl_read() devolve
 *    WANT_READ na hora; o leitor solta o lock e espera com select() FORA dele.
 *    Assim o leitor nunca segura o lock dormindo;
 *  - o escritor segura o lock por UM registro TLS (até 16 KiB) e solta: entre
 *    registros de um frame grande o leitor consegue processar input/ACK.
 *    Exceção: se o buffer do socket encher (WANT_WRITE), o escritor espera
 *    com o lock, porque o mbedTLS exige repetir a MESMA escrita antes de
 *    qualquer outra operação no contexto.
 */
struct rd_tls {
    rd_socket *sock;            /* dono */
    rd_mutex *lock;
    atomic_bool shut;
    atomic_bool handshake_done; /* lido por outras threads (envio de input) */
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_x509_crt own_crt;   /* cópias PRÓPRIAS da identidade: nada de */
    mbedtls_pk_context own_key; /* estado do mbedTLS compartilhado entre conexões */
    uint8_t peer_fp[RD_FP_SIZE];
};

/* --- BIO: a ponte entre o mbedTLS e o nosso rd_socket -------------------- */

static int rd_bio_send(void *ctx, const unsigned char *buf, size_t len)
{
    rd_tls *t = ctx;
    size_t sent = 0;
    rd_err err = rd_net_send_some(t->sock, buf, len, &sent);
    if (err == RD_OK) {
        return (int)sent;   /* send_some limita a INT_MAX */
    }
    return err == RD_ERR_WOULD_BLOCK ? MBEDTLS_ERR_SSL_WANT_WRITE : MBEDTLS_ERR_NET_CONN_RESET;
}

static int rd_bio_recv(void *ctx, unsigned char *buf, size_t len)
{
    rd_tls *t = ctx;
    size_t got = 0;
    rd_err err = rd_net_recv_some(t->sock, buf, len, &got);
    if (err == RD_OK) {
        return (int)got;
    }
    if (err == RD_ERR_WOULD_BLOCK) {
        return MBEDTLS_ERR_SSL_WANT_READ;
    }
    return 0;   /* 0 = fim de conexão para o mbedTLS */
}

static rd_err rd_tls_map(int r)
{
    switch (r) {
    case 0:
    case MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY:
    case MBEDTLS_ERR_SSL_CONN_EOF:
    case MBEDTLS_ERR_NET_CONN_RESET:
        return RD_ERR_CLOSED;
    default:
        return RD_ERR_CRYPTO;   /* alerta, MAC inválido, certificado recusado... */
    }
}

/* Espera o socket (fora do lock, exceto no caso WANT_WRITE do escritor).
 * deadline = 0: sem limite. */
static rd_err rd_tls_wait(rd_tls *t, bool want_write, uint64_t deadline)
{
    if (atomic_load(&t->shut)) {
        return RD_ERR_CLOSED;
    }
    uint32_t slice = RD_TLS_WAIT_SLICE_MS;
    if (deadline != 0) {
        uint64_t now = rd_time_ms();
        if (now >= deadline) {
            return RD_ERR_TIMEOUT;
        }
        if (deadline - now < slice) {
            slice = (uint32_t)(deadline - now);
        }
    }
    rd_err err = rd_net_wait(t->sock, want_write, slice);
    return (err == RD_OK || err == RD_ERR_TIMEOUT) ? RD_OK : RD_ERR_CLOSED;
}

/* --- Criação e handshake ------------------------------------------------- */

static rd_err rd_tls_setup(rd_tls *t, const rd_identity *id, rd_tls_role role)
{
    const uint8_t *key = NULL, *crt = NULL;
    size_t key_len = 0, crt_len = 0;
    rd_identity_key_der(id, &key, &key_len);
    rd_identity_crt_der(id, &crt, &crt_len);

    if (mbedtls_x509_crt_parse_der(&t->own_crt, crt, crt_len) != 0 ||
        mbedtls_pk_parse_key(&t->own_key, key, key_len, NULL, 0, mbedtls_psa_get_random,
                             MBEDTLS_PSA_RANDOM_STATE) != 0 ||
        mbedtls_ssl_config_defaults(&t->conf,
                                    role == RD_TLS_SERVER ? MBEDTLS_SSL_IS_SERVER
                                                          : MBEDTLS_SSL_IS_CLIENT,
                                    MBEDTLS_SSL_TRANSPORT_STREAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT) != 0) {
        return RD_ERR_CRYPTO;
    }
    /* Só TLS 1.3: um atacante no meio não consegue forçar uma versão antiga. */
    mbedtls_ssl_conf_min_tls_version(&t->conf, MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_conf_max_tls_version(&t->conf, MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_conf_rng(&t->conf, mbedtls_psa_get_random, MBEDTLS_PSA_RANDOM_STATE);
    /*
     * OPTIONAL: o certificado do outro lado é exigido e a assinatura do
     * handshake (CertificateVerify) é verificada, mas não há CA para validar a
     * cadeia, porque a confiança é decidida por impressão digital (TOFU). A
     * presença do certificado é conferida em rd_tls_handshake().
     * No servidor, isto também faz o host PEDIR o certificado do viewer.
     */
    mbedtls_ssl_conf_authmode(&t->conf, MBEDTLS_SSL_VERIFY_OPTIONAL);

    if (mbedtls_ssl_conf_own_cert(&t->conf, &t->own_crt, &t->own_key) != 0 ||
        mbedtls_ssl_setup(&t->ssl, &t->conf) != 0) {
        return RD_ERR_CRYPTO;
    }
    /* Sem nome de servidor: identificamos pela chave, não por nome (DNS/CA). */
    if (role == RD_TLS_CLIENT && mbedtls_ssl_set_hostname(&t->ssl, NULL) != 0) {
        return RD_ERR_CRYPTO;
    }
    mbedtls_ssl_set_bio(&t->ssl, t, rd_bio_send, rd_bio_recv, NULL);
    return RD_OK;
}

rd_err rd_tls_create(rd_socket **sock, const rd_identity *id, rd_tls_role role, rd_tls **out)
{
    if (sock == NULL || *sock == NULL || id == NULL || out == NULL) {
        if (sock != NULL) {
            rd_net_close(sock);   /* contrato: a posse do socket é sempre nossa */
        }
        return RD_ERR_INVALID_ARG;
    }
    *out = NULL;
    rd_tls *t = calloc(1, sizeof *t);
    if (t == NULL) {
        rd_net_close(sock);
        return RD_ERR_NO_MEMORY;
    }
    t->sock = *sock;
    *sock = NULL;
    atomic_init(&t->shut, false);
    atomic_init(&t->handshake_done, false);
    /* init de tudo ANTES de qualquer falha possível: rd_tls_close() pode
     * então liberar a estrutura em qualquer estado. */
    mbedtls_ssl_init(&t->ssl);
    mbedtls_ssl_config_init(&t->conf);
    mbedtls_x509_crt_init(&t->own_crt);
    mbedtls_pk_init(&t->own_key);

    rd_err err = rd_mutex_create(&t->lock);
    if (err == RD_OK) {
        err = rd_tls_setup(t, id, role);
    }
    if (err == RD_OK) {
        err = rd_net_set_nonblocking(t->sock, true);
    }
    if (err != RD_OK) {
        rd_tls_close(&t);
        return err;
    }
    *out = t;
    return RD_OK;
}

rd_err rd_tls_handshake(rd_tls *t, uint32_t timeout_ms)
{
    if (t == NULL || timeout_ms == 0) {
        return RD_ERR_INVALID_ARG;
    }
    uint64_t deadline = rd_time_ms() + timeout_ms;
    for (;;) {
        rd_mutex_lock(t->lock);
        int r = mbedtls_ssl_handshake(&t->ssl);
        rd_mutex_unlock(t->lock);
        if (r == 0) {
            break;
        }
        if (r != MBEDTLS_ERR_SSL_WANT_READ && r != MBEDTLS_ERR_SSL_WANT_WRITE) {
            return r == MBEDTLS_ERR_SSL_CONN_EOF || r == MBEDTLS_ERR_NET_CONN_RESET
                       ? RD_ERR_CLOSED : RD_ERR_CRYPTO;
        }
        rd_err err = rd_tls_wait(t, r == MBEDTLS_ERR_SSL_WANT_WRITE, deadline);
        if (err != RD_OK) {
            return err;
        }
    }

    /* Sem certificado do outro lado não há identidade para conferir: recusa. */
    const mbedtls_x509_crt *peer = mbedtls_ssl_get_peer_cert(&t->ssl);
    if (peer == NULL) {
        return RD_ERR_CRYPTO;
    }
    rd_err err = rd_pk_fingerprint(&peer->pk, t->peer_fp);
    atomic_store(&t->handshake_done, err == RD_OK);
    return err;
}

void rd_tls_peer_fingerprint(const rd_tls *t, uint8_t out[RD_FP_SIZE])
{
    memcpy(out, t->peer_fp, RD_FP_SIZE);
}

/* --- Envio e recepção ----------------------------------------------------- */

/* Escreve UM registro TLS (até 16 KiB), segurando o lock só durante ele. */
static rd_err rd_tls_write_record(rd_tls *t, const unsigned char *p, size_t len, size_t *written)
{
    uint64_t deadline = rd_time_ms() + RD_TLS_SEND_STALL_MS;
    rd_err err = RD_OK;
    rd_mutex_lock(t->lock);
    for (;;) {
        int r = mbedtls_ssl_write(&t->ssl, p, len);
        if (r > 0) {
            *written = (size_t)r;
            break;
        }
        if (r != MBEDTLS_ERR_SSL_WANT_WRITE && r != MBEDTLS_ERR_SSL_WANT_READ) {
            err = rd_tls_map(r);
            break;
        }
        /* Buffer do socket cheio: espera COM o lock (ver comentário no topo). */
        if ((err = rd_tls_wait(t, r == MBEDTLS_ERR_SSL_WANT_WRITE, deadline)) != RD_OK) {
            break;
        }
    }
    rd_mutex_unlock(t->lock);
    return err;
}

rd_err rd_tls_send_all(rd_tls *t, const void *buf, size_t len)
{
    if (t == NULL || (buf == NULL && len > 0)) {
        return RD_ERR_INVALID_ARG;
    }
    if (!atomic_load(&t->handshake_done) || atomic_load(&t->shut)) {
        return RD_ERR_CLOSED;
    }
    const unsigned char *p = buf;
    while (len > 0) {
        size_t written = 0;
        rd_err err = rd_tls_write_record(t, p, len, &written);
        if (err != RD_OK) {
            return err;
        }
        p += written;
        len -= written;
    }
    return RD_OK;
}

rd_err rd_tls_recv_all(rd_tls *t, void *buf, size_t len, uint32_t timeout_ms)
{
    if (t == NULL || (buf == NULL && len > 0)) {
        return RD_ERR_INVALID_ARG;
    }
    if (!atomic_load(&t->handshake_done)) {
        return RD_ERR_CLOSED;
    }
    uint64_t deadline = timeout_ms ? rd_time_ms() + timeout_ms : 0;
    unsigned char *p = buf;
    while (len > 0) {
        rd_mutex_lock(t->lock);   /* seção crítica: decifrar o que já chegou, sem esperar */
        int r = mbedtls_ssl_read(&t->ssl, p, len);
        rd_mutex_unlock(t->lock);
        if (r > 0) {
            p += r;
            len -= (size_t)r;
            continue;
        }
        if (r != MBEDTLS_ERR_SSL_WANT_READ && r != MBEDTLS_ERR_SSL_WANT_WRITE) {
            return rd_tls_map(r);
        }
        rd_err err = rd_tls_wait(t, r == MBEDTLS_ERR_SSL_WANT_WRITE, deadline);
        if (err != RD_OK) {
            return err;
        }
    }
    return RD_OK;
}

void rd_tls_shutdown(rd_tls *t)
{
    if (t != NULL) {
        atomic_store(&t->shut, true);   /* primeiro a flag, depois acorda o select */
        rd_net_shutdown(t->sock);
    }
}

void rd_tls_close(rd_tls **tp)
{
    if (tp == NULL || *tp == NULL) {
        return;
    }
    rd_tls *t = *tp;
    if (atomic_load(&t->handshake_done) && !atomic_load(&t->shut)) {
        /* Melhor esforço: avisa o fim cifrado (close_notify), sem esperar. */
        mbedtls_ssl_close_notify(&t->ssl);
    }
    mbedtls_ssl_free(&t->ssl);
    mbedtls_ssl_config_free(&t->conf);
    mbedtls_x509_crt_free(&t->own_crt);
    mbedtls_pk_free(&t->own_key);
    rd_mutex_destroy(&t->lock);
    rd_net_close(&t->sock);
    free(t);
    *tp = NULL;
}
