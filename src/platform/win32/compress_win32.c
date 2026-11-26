#include "rd/platform/compress.h"

#include <stdint.h>
#include <stdlib.h>
#include <windows.h>
#include <compressapi.h>

/*
 * XPRESS em modo RAW: sem cabeçalho por bloco (economiza bytes por tile),
 * em troca o descompressor precisa saber o tamanho original, que nós já
 * sabemos (w * h * 4). XPRESS sem Huffman é o algoritmo mais rápido da API.
 */
struct rd_compressor {
    COMPRESSOR_HANDLE comp;
    DECOMPRESSOR_HANDLE decomp;
};

rd_err rd_compressor_create(rd_compressor **out)
{
    if (out == NULL) {
        return RD_ERR_INVALID_ARG;
    }
    *out = NULL;
    rd_compressor *c = calloc(1, sizeof *c);
    if (c == NULL) {
        return RD_ERR_NO_MEMORY;
    }
    const DWORD algo = COMPRESS_ALGORITHM_XPRESS | COMPRESS_RAW;
    if (!CreateCompressor(algo, NULL, &c->comp) || !CreateDecompressor(algo, NULL, &c->decomp)) {
        if (c->comp) {
            CloseCompressor(c->comp);
        }
        free(c);
        return RD_ERR_PLATFORM;
    }
    *out = c;
    return RD_OK;
}

void rd_compressor_destroy(rd_compressor **c)
{
    if (c == NULL || *c == NULL) {
        return;
    }
    CloseCompressor((*c)->comp);
    CloseDecompressor((*c)->decomp);
    free(*c);
    *c = NULL;
}

rd_err rd_compress(rd_compressor *c, const void *src, size_t src_len,
                   void *dst, size_t dst_cap, size_t *out_len)
{
    SIZE_T n = 0;
    /* A API declara a entrada como PVOID (não const), mas não a modifica:
     * o cast que remove o const é seguro e fica restrito a esta linha. */
    if (!Compress(c->comp, (void *)(uintptr_t)src, src_len, dst, dst_cap, &n)) {
        return GetLastError() == ERROR_INSUFFICIENT_BUFFER ? RD_ERR_FULL : RD_ERR_PLATFORM;
    }
    *out_len = n;
    return RD_OK;
}

rd_err rd_decompress(rd_compressor *c, const void *src, size_t src_len,
                     void *dst, size_t dst_len)
{
    SIZE_T n = 0;
    /* Dados vindos da rede: qualquer falha ou tamanho divergente é erro de protocolo. */
    if (!Decompress(c->decomp, (void *)(uintptr_t)src, src_len, dst, dst_len, &n) || n != dst_len) {
        return RD_ERR_PROTOCOL;
    }
    return RD_OK;
}
