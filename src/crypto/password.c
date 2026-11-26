#include "rd/crypto/password.h"

#include <stdlib.h>
#include <string.h>

#include <psa/crypto.h>

#include "mbedtls/md.h"
#include "mbedtls/pkcs5.h"
#include "mbedtls/platform_util.h"
#include "rd/base/bytes.h"
#include "rd/platform/fs.h"
#include "rd/platform/secret.h"

enum {
    RD_PW_MIN_ITER = 1000,         /* limites ao CARREGAR: um arquivo adulterado não  */
    RD_PW_MAX_ITER = 10000000,     /* consegue zerar a proteção nem travar o host     */
    RD_UA_FILE_MAX = 4096
};

/* Envelope dentro do blob DPAPI (serializado byte a byte, little-endian). */
static const uint8_t RD_UA_MAGIC[5] = { 'R', 'D', 'U', 'A', 1 };
enum { RD_UA_SIZE = 5 + 1 + 4 + RD_PW_SALT_SIZE + RD_PW_HASH_SIZE };

static rd_err rd_pbkdf2(const char *password, const uint8_t *salt, uint32_t iterations,
                        uint8_t out[RD_PW_HASH_SIZE])
{
    size_t len = strlen(password);
    int r = mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA256, (const unsigned char *)password, len,
                                          salt, RD_PW_SALT_SIZE, iterations, RD_PW_HASH_SIZE, out);
    return r == 0 ? RD_OK : RD_ERR_CRYPTO;
}

rd_err rd_password_record_make(const char *password, uint32_t iterations, rd_password_record *out)
{
    if (password == NULL || out == NULL || password[0] == '\0' || iterations < RD_PW_MIN_ITER ||
        iterations > RD_PW_MAX_ITER) {
        return RD_ERR_INVALID_ARG;
    }
    out->iterations = iterations;
    if (psa_generate_random(out->salt, sizeof out->salt) != PSA_SUCCESS) {
        return RD_ERR_CRYPTO;
    }
    return rd_pbkdf2(password, out->salt, iterations, out->hash);
}

bool rd_password_verify(const rd_password_record *rec, const char *password)
{
    if (rec == NULL || password == NULL || rec->iterations < RD_PW_MIN_ITER ||
        rec->iterations > RD_PW_MAX_ITER) {
        return false;
    }
    uint8_t got[RD_PW_HASH_SIZE];
    if (rd_pbkdf2(password, rec->salt, rec->iterations, got) != RD_OK) {
        return false;
    }
    /* Tempo constante: percorre os 32 bytes sempre, acumulando as diferenças. */
    uint8_t diff = 0;
    for (size_t i = 0; i < RD_PW_HASH_SIZE; i++) {
        diff |= (uint8_t)(got[i] ^ rec->hash[i]);
    }
    mbedtls_platform_zeroize(got, sizeof got);
    return diff == 0;
}

rd_err rd_unattended_save(const char *path, bool enabled, const rd_password_record *rec)
{
    if (path == NULL || rec == NULL) {
        return RD_ERR_INVALID_ARG;
    }
    uint8_t plain[RD_UA_SIZE];
    memcpy(plain, RD_UA_MAGIC, sizeof RD_UA_MAGIC);
    plain[5] = enabled ? 1u : 0u;
    rd_put_u32le(plain + 6, rec->iterations);
    memcpy(plain + 10, rec->salt, RD_PW_SALT_SIZE);
    memcpy(plain + 10 + RD_PW_SALT_SIZE, rec->hash, RD_PW_HASH_SIZE);

    uint8_t *sealed = NULL;
    size_t sealed_len = 0;
    rd_err err = rd_secret_protect(plain, sizeof plain, &sealed, &sealed_len);
    mbedtls_platform_zeroize(plain, sizeof plain);
    if (err == RD_OK) {
        err = rd_fs_write_file(path, sealed, sealed_len);
    }
    free(sealed);
    sealed = NULL;
    return err;
}

rd_err rd_unattended_load(const char *path, bool *enabled, rd_password_record *rec)
{
    if (path == NULL || enabled == NULL || rec == NULL) {
        return RD_ERR_INVALID_ARG;
    }
    *enabled = false;
    uint8_t *file = NULL;
    size_t file_len = 0;
    rd_err err = rd_fs_read_file(path, RD_UA_FILE_MAX, &file, &file_len);
    if (err != RD_OK) {
        return err;   /* RD_ERR_NOT_FOUND = nunca configurado */
    }
    uint8_t *plain = NULL;
    size_t plain_len = 0;
    err = rd_secret_unprotect(file, file_len, &plain, &plain_len);
    free(file);
    file = NULL;
    if (err != RD_OK) {
        return err;
    }
    if (plain_len != RD_UA_SIZE || memcmp(plain, RD_UA_MAGIC, sizeof RD_UA_MAGIC) != 0 ||
        plain[5] > 1) {
        err = RD_ERR_CRYPTO;
    } else {
        rec->iterations = rd_get_u32le(plain + 6);
        memcpy(rec->salt, plain + 10, RD_PW_SALT_SIZE);
        memcpy(rec->hash, plain + 10 + RD_PW_SALT_SIZE, RD_PW_HASH_SIZE);
        if (rec->iterations < RD_PW_MIN_ITER || rec->iterations > RD_PW_MAX_ITER) {
            err = RD_ERR_CRYPTO;
        } else {
            *enabled = plain[5] == 1;
        }
    }
    rd_secret_free(&plain, plain_len);
    return err;
}
