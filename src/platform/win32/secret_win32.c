#include "rd/platform/secret.h"

#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <dpapi.h>

/* Copia o resultado da DPAPI (alocado com LocalAlloc) para um buffer do
 * malloc, para o chamador liberar sempre do mesmo jeito (free/rd_secret_free). */
static rd_err rd_blob_take(DATA_BLOB *blob, uint8_t **out, size_t *out_len)
{
    uint8_t *copy = malloc(blob->cbData ? blob->cbData : 1u);
    if (copy != NULL) {
        memcpy(copy, blob->pbData, blob->cbData);
        *out = copy;
        *out_len = blob->cbData;
    }
    SecureZeroMemory(blob->pbData, blob->cbData);
    LocalFree(blob->pbData);
    blob->pbData = NULL;
    return copy ? RD_OK : RD_ERR_NO_MEMORY;
}

rd_err rd_secret_protect(const uint8_t *in, size_t len, uint8_t **out, size_t *out_len)
{
    if (in == NULL || out == NULL || out_len == NULL || len > 0xFFFFFFFFu) {
        return RD_ERR_INVALID_ARG;
    }
    *out = NULL;
    DATA_BLOB plain = { (DWORD)len, (BYTE *)(uintptr_t)in }, sealed = { 0, NULL };
    /* UI_FORBIDDEN: nunca abrir diálogo (a chamada pode vir de uma thread sem janela). */
    if (!CryptProtectData(&plain, L"RDesk identity", NULL, NULL, NULL,
                          CRYPTPROTECT_UI_FORBIDDEN, &sealed)) {
        return RD_ERR_PLATFORM;
    }
    return rd_blob_take(&sealed, out, out_len);
}

rd_err rd_secret_unprotect(const uint8_t *in, size_t len, uint8_t **out, size_t *out_len)
{
    if (in == NULL || out == NULL || out_len == NULL || len > 0xFFFFFFFFu) {
        return RD_ERR_INVALID_ARG;
    }
    *out = NULL;
    DATA_BLOB sealed = { (DWORD)len, (BYTE *)(uintptr_t)in }, plain = { 0, NULL };
    if (!CryptUnprotectData(&sealed, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &plain)) {
        return RD_ERR_CRYPTO;   /* outro usuário/PC ou arquivo corrompido */
    }
    return rd_blob_take(&plain, out, out_len);
}

void rd_secret_free(uint8_t **buf, size_t len)
{
    if (buf != NULL && *buf != NULL) {
        SecureZeroMemory(*buf, len);
        free(*buf);
        *buf = NULL;
    }
}
