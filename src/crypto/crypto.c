#include "rd/crypto/crypto.h"

#include <psa/crypto.h>

#include "mbedtls/threading.h"
#include "rd/platform/thread.h"

/* --- Ponte de mutex: mbedTLS (THREADING_ALT) -> rd_mutex ----------------- */

static void rd_mbed_mutex_init(mbedtls_threading_mutex_t *m)
{
    rd_mutex *mx = NULL;
    /* Se falhar, impl fica NULL e o lock devolve erro (contrato do mbedTLS). */
    m->impl = rd_mutex_create(&mx) == RD_OK ? mx : NULL;
}

static void rd_mbed_mutex_free(mbedtls_threading_mutex_t *m)
{
    rd_mutex *mx = m->impl;
    rd_mutex_destroy(&mx);
    m->impl = NULL;
}

static int rd_mbed_mutex_lock(mbedtls_threading_mutex_t *m)
{
    if (m->impl == NULL) {
        return MBEDTLS_ERR_THREADING_BAD_INPUT_DATA;
    }
    rd_mutex_lock(m->impl);
    return 0;
}

static int rd_mbed_mutex_unlock(mbedtls_threading_mutex_t *m)
{
    if (m->impl == NULL) {
        return MBEDTLS_ERR_THREADING_BAD_INPUT_DATA;
    }
    rd_mutex_unlock(m->impl);
    return 0;
}

rd_err rd_crypto_init(void)
{
    /* Ordem exigida pelo mbedTLS: mutexes primeiro, depois o núcleo PSA
     * (que já cria os mutexes globais e semeia o gerador aleatório com a
     * entropia do SO: BCryptGenRandom no Windows). */
    mbedtls_threading_set_alt(rd_mbed_mutex_init, rd_mbed_mutex_free, rd_mbed_mutex_lock,
                              rd_mbed_mutex_unlock);
    if (psa_crypto_init() != PSA_SUCCESS) {
        mbedtls_threading_free_alt();
        return RD_ERR_CRYPTO;
    }
    return RD_OK;
}

rd_err rd_crypto_random(void *buf, size_t len)
{
    return psa_generate_random(buf, len) == PSA_SUCCESS ? RD_OK : RD_ERR_CRYPTO;
}

void rd_crypto_cleanup(void)
{
    mbedtls_psa_crypto_free();
    mbedtls_threading_free_alt();
}
