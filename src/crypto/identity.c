#include "rd/crypto/identity.h"

#include <stdlib.h>
#include <string.h>

#include <psa/crypto.h>

#include "crypto_internal.h"
#include "mbedtls/ecp.h"
#include "mbedtls/pk.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/psa_util.h"
#include "mbedtls/sha256.h"
#include "mbedtls/x509_crt.h"
#include "rd/platform/fs.h"
#include "rd/platform/secret.h"

enum {
    RD_KEY_DER_MAX = 256,     /* chave EC P-256 em DER: ~121 bytes */
    RD_CRT_DER_MAX = 1024,    /* certificado mínimo: ~350 bytes */
    RD_ID_FILE_MAX = 16 * 1024
};

/* Envelope dentro do blob DPAPI: magia + versão + DER da chave. A magia
 * detecta um arquivo trocado/corrompido antes de tentar interpretar a chave. */
static const uint8_t RD_ID_MAGIC[5] = { 'R', 'D', 'I', 'D', 1 };

struct rd_identity {
    uint8_t key_der[RD_KEY_DER_MAX];
    size_t key_len;
    uint8_t crt_der[RD_CRT_DER_MAX];
    size_t crt_len;
    uint8_t fp[RD_FP_SIZE];
};

void rd_identity_key_der(const rd_identity *id, const uint8_t **der, size_t *len)
{
    *der = id->key_der;
    *len = id->key_len;
}

void rd_identity_crt_der(const rd_identity *id, const uint8_t **der, size_t *len)
{
    *der = id->crt_der;
    *len = id->crt_len;
}

void rd_identity_fingerprint(const rd_identity *id, uint8_t out[RD_FP_SIZE])
{
    memcpy(out, id->fp, RD_FP_SIZE);
}

rd_err rd_pk_fingerprint(const mbedtls_pk_context *pk, uint8_t out[RD_FP_SIZE])
{
    unsigned char buf[256];
    /* As funções *_der do mbedTLS escrevem no FIM do buffer e devolvem o tamanho. */
    int n = mbedtls_pk_write_pubkey_der(pk, buf, sizeof buf);
    if (n <= 0) {
        return RD_ERR_CRYPTO;
    }
    return mbedtls_sha256(buf + sizeof buf - (size_t)n, (size_t)n, out, 0) == 0 ? RD_OK
                                                                              : RD_ERR_CRYPTO;
}

/* Certificado X.509 autoassinado com a própria chave. Ninguém valida a cadeia
 * (não há CA): ele só existe porque o TLS transporta chaves dentro de
 * certificados. A prova de posse da chave vem do CertificateVerify do TLS 1.3. */
static rd_err rd_make_self_signed(mbedtls_pk_context *pk, rd_identity *id)
{
    mbedtls_x509write_cert crt;
    mbedtls_x509write_crt_init(&crt);
    mbedtls_x509write_crt_set_version(&crt, MBEDTLS_X509_CRT_VERSION_3);
    mbedtls_x509write_crt_set_md_alg(&crt, MBEDTLS_MD_SHA256);
    mbedtls_x509write_crt_set_subject_key(&crt, pk);
    mbedtls_x509write_crt_set_issuer_key(&crt, pk);

    uint8_t serial[16];
    rd_err err = RD_ERR_CRYPTO;
    unsigned char buf[RD_CRT_DER_MAX];
    if (psa_generate_random(serial, sizeof serial) != PSA_SUCCESS) {
        goto done;
    }
    serial[0] = (uint8_t)((serial[0] & 0x7Fu) | 0x40u);   /* positivo e sem zero à esquerda */

    if (mbedtls_x509write_crt_set_subject_name(&crt, "CN=RDesk") != 0 ||
        mbedtls_x509write_crt_set_issuer_name(&crt, "CN=RDesk") != 0 ||
        mbedtls_x509write_crt_set_serial_raw(&crt, serial, sizeof serial) != 0 ||
        mbedtls_x509write_crt_set_validity(&crt, "20250101000000", "20991231235959") != 0) {
        goto done;
    }
    int n = mbedtls_x509write_crt_der(&crt, buf, sizeof buf, mbedtls_psa_get_random,
                                      MBEDTLS_PSA_RANDOM_STATE);
    if (n > 0) {
        memcpy(id->crt_der, buf + sizeof buf - (size_t)n, (size_t)n);
        id->crt_len = (size_t)n;
        err = RD_OK;
    }
done:
    mbedtls_x509write_crt_free(&crt);
    return err;
}

/* Monta a identidade a partir de uma chave já carregada/gerada. */
static rd_err rd_identity_from_pk(mbedtls_pk_context *pk, rd_identity **out)
{
    if (mbedtls_pk_get_type(pk) != MBEDTLS_PK_ECKEY ||
        mbedtls_ecp_keypair_get_group_id(mbedtls_pk_ec(*pk)) != MBEDTLS_ECP_DP_SECP256R1) {
        return RD_ERR_CRYPTO;   /* só aceitamos o tipo de chave que nós mesmos geramos */
    }
    rd_identity *id = calloc(1, sizeof *id);
    if (id == NULL) {
        return RD_ERR_NO_MEMORY;
    }
    unsigned char buf[RD_KEY_DER_MAX];
    int n = mbedtls_pk_write_key_der(pk, buf, sizeof buf);
    rd_err err = RD_ERR_CRYPTO;
    if (n > 0) {
        memcpy(id->key_der, buf + sizeof buf - (size_t)n, (size_t)n);
        id->key_len = (size_t)n;
        err = rd_make_self_signed(pk, id);
    }
    if (err == RD_OK) {
        err = rd_pk_fingerprint(pk, id->fp);
    }
    mbedtls_platform_zeroize(buf, sizeof buf);   /* cópia da chave privada na stack */
    if (err != RD_OK) {
        rd_identity_destroy(&id);
        return err;
    }
    *out = id;
    return RD_OK;
}

rd_err rd_identity_generate(rd_identity **out)
{
    if (out == NULL) {
        return RD_ERR_INVALID_ARG;
    }
    *out = NULL;
    mbedtls_pk_context pk;
    mbedtls_pk_init(&pk);
    rd_err err = RD_ERR_CRYPTO;
    if (mbedtls_pk_setup(&pk, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY)) == 0 &&
        mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(pk), mbedtls_psa_get_random,
                            MBEDTLS_PSA_RANDOM_STATE) == 0) {
        err = rd_identity_from_pk(&pk, out);
    }
    mbedtls_pk_free(&pk);   /* também zera a chave em memória */
    return err;
}

static rd_err rd_identity_from_key_der(const uint8_t *der, size_t len, rd_identity **out)
{
    mbedtls_pk_context pk;
    mbedtls_pk_init(&pk);
    rd_err err = RD_ERR_CRYPTO;
    if (mbedtls_pk_parse_key(&pk, der, len, NULL, 0, mbedtls_psa_get_random,
                             MBEDTLS_PSA_RANDOM_STATE) == 0) {
        err = rd_identity_from_pk(&pk, out);
    }
    mbedtls_pk_free(&pk);
    return err;
}

static rd_err rd_identity_save(const rd_identity *id, const char *path)
{
    uint8_t plain[sizeof RD_ID_MAGIC + RD_KEY_DER_MAX];
    memcpy(plain, RD_ID_MAGIC, sizeof RD_ID_MAGIC);
    memcpy(plain + sizeof RD_ID_MAGIC, id->key_der, id->key_len);

    uint8_t *sealed = NULL;
    size_t sealed_len = 0;
    rd_err err = rd_secret_protect(plain, sizeof RD_ID_MAGIC + id->key_len, &sealed, &sealed_len);
    mbedtls_platform_zeroize(plain, sizeof plain);
    if (err == RD_OK) {
        err = rd_fs_write_file(path, sealed, sealed_len);
    }
    free(sealed);
    sealed = NULL;
    return err;
}

rd_err rd_identity_load_or_create(const char *path, rd_identity **out)
{
    if (path == NULL || out == NULL) {
        return RD_ERR_INVALID_ARG;
    }
    *out = NULL;

    uint8_t *file = NULL;
    size_t file_len = 0;
    rd_err err = rd_fs_read_file(path, RD_ID_FILE_MAX, &file, &file_len);
    if (err == RD_ERR_NOT_FOUND) {
        /* Primeira execução: cria a identidade deste PC. */
        if ((err = rd_identity_generate(out)) == RD_OK &&
            (err = rd_identity_save(*out, path)) != RD_OK) {
            rd_identity_destroy(out);
        }
        return err;
    }
    if (err != RD_OK) {
        return err;
    }

    uint8_t *plain = NULL;
    size_t plain_len = 0;
    err = rd_secret_unprotect(file, file_len, &plain, &plain_len);
    free(file);
    file = NULL;
    if (err != RD_OK) {
        return err;
    }
    if (plain_len <= sizeof RD_ID_MAGIC || memcmp(plain, RD_ID_MAGIC, sizeof RD_ID_MAGIC) != 0) {
        err = RD_ERR_CRYPTO;
    } else {
        err = rd_identity_from_key_der(plain + sizeof RD_ID_MAGIC, plain_len - sizeof RD_ID_MAGIC,
                                       out);
    }
    rd_secret_free(&plain, plain_len);
    return err;
}

void rd_identity_destroy(rd_identity **id)
{
    if (id != NULL && *id != NULL) {
        mbedtls_platform_zeroize(*id, sizeof **id);   /* apaga a chave privada */
        free(*id);
        *id = NULL;
    }
}
