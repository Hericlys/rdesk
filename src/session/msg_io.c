#include "msg_io.h"

#include <stdlib.h>

static rd_err rd_msg_recv_header(rd_socket *s, rd_msg_header *hdr)
{
    uint8_t raw[RD_PROTO_HEADER_SIZE];
    rd_err err = rd_net_recv_all(s, raw, sizeof raw);
    if (err != RD_OK) {
        return err;
    }
    return rd_proto_header_decode(raw, hdr);
}

rd_err rd_msg_recv(rd_socket *s, rd_msg_header *hdr, uint8_t *buf, size_t cap)
{
    rd_err err = rd_msg_recv_header(s, hdr);
    if (err != RD_OK) {
        return err;
    }
    if (hdr->length > cap) {
        return RD_ERR_PROTOCOL;
    }
    return hdr->length ? rd_net_recv_all(s, buf, hdr->length) : RD_OK;
}

rd_err rd_msg_recv_grow(rd_socket *s, rd_msg_header *hdr, uint8_t **buf, size_t *cap)
{
    rd_err err = rd_msg_recv_header(s, hdr);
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
    return hdr->length ? rd_net_recv_all(s, *buf, hdr->length) : RD_OK;
}
