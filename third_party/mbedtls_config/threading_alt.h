#ifndef RD_MBEDTLS_THREADING_ALT_H
#define RD_MBEDTLS_THREADING_ALT_H

/* Mutex do mbedTLS (MBEDTLS_THREADING_ALT): guarda um rd_mutex* opaco.
 * impl == NULL significa "init falhou" e o lock devolve erro (contrato da API). */
typedef struct mbedtls_threading_mutex_t {
    void *impl;
} mbedtls_threading_mutex_t;

#endif /* RD_MBEDTLS_THREADING_ALT_H */
