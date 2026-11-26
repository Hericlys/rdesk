#ifndef RD_PLATFORM_COMPRESS_H
#define RD_PLATFORM_COMPRESS_H

/*
 * Compressão sem perdas de blocos (tiles). No Windows usa a Compression API
 * do sistema (XPRESS): rápida, sem dependência externa e presente desde o
 * Windows 8. Em outro SO, a implementação pode usar LZ4 com a mesma interface.
 *
 * Uso: um rd_compressor por thread (os handles internos não são thread-safe).
 */

#include <stddef.h>

#include "rd/base/err.h"

typedef struct rd_compressor rd_compressor;

rd_err rd_compressor_create(rd_compressor **out);
void   rd_compressor_destroy(rd_compressor **c);

/* RD_ERR_FULL se o resultado não couber em dst_cap (o chamador envia raw). */
rd_err rd_compress(rd_compressor *c, const void *src, size_t src_len,
                   void *dst, size_t dst_cap, size_t *out_len);

/* dst_len é o tamanho EXATO esperado; diferente disso => RD_ERR_PROTOCOL. */
rd_err rd_decompress(rd_compressor *c, const void *src, size_t src_len,
                     void *dst, size_t dst_len);

#endif /* RD_PLATFORM_COMPRESS_H */
