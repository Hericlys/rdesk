#include "msg_io.h"

#include <stdlib.h>

static rd_err rd_msg_recv_header(rd_tls *t, rd_msg_header *hdr, uint32_t timeout_ms)
{
    uint8_t raw[RD_PROTO_HEADER_SIZE];
    rd_err err = rd_tls_recv_all(t, raw, sizeof raw, timeout_ms);
    if (err != RD_OK) {
        return err;
    }
    return rd_proto_header_decode(raw, hdr);
}

rd_err rd_msg_recv(rd_tls *t, rd_msg_header *hdr, uint8_t *buf, size_t cap, uint32_t timeout_ms)
{
    rd_err err = rd_msg_recv_header(t, hdr, timeout_ms);
    if (err != RD_OK) {
        return err;
    }
    if (hdr->length > cap) {
        return RD_ERR_PROTOCOL;
    }
    return hdr->length ? rd_tls_recv_all(t, buf, hdr->length, timeout_ms) : RD_OK;
}

rd_err rd_msg_recv_grow(rd_tls *t, rd_msg_header *hdr, uint8_t **buf, size_t *cap)
{
    rd_err err = rd_msg_recv_header(t, hdr, 0);
    if (err != RD_OK) {
        return err;
    }
    if (hdr->length > *cap) {
        /* Cresce só quando chega uma mensagem maior que todas as anteriores:
         * depois de poucos frames o buffer estabiliza e não há mais realloc. */
        uint8_t *bigger = realloc(*buf, hdr->length);
        if (bigger == NULL) {
            return RD_ERR_NO_MEMORY;   /* *buf antigo continua válido e do chamador */
        }
        *buf = bigger;
        *cap = hdr->length;
    }
    return hdr->length ? rd_tls_recv_all(t, *buf, hdr->length, 0) : RD_OK;
}
