#include "rd/proto/relay.h"

#include <string.h>

#include "rd/base/bytes.h"

static const uint8_t RELAY_MAGIC[4] = { 'R', 'D', 'R', 'L' };

void rd_relay_write_preamble(rd_relay_kind kind, uint8_t out[RD_RELAY_PREAMBLE_SIZE])
{
    memcpy(out, RELAY_MAGIC, sizeof RELAY_MAGIC);
    out[4] = RD_RELAY_VERSION;
    out[5] = (uint8_t)kind;
}

rd_err rd_relay_read_preamble(const uint8_t in[RD_RELAY_PREAMBLE_SIZE], rd_relay_kind *kind)
{
    if (memcmp(in, RELAY_MAGIC, sizeof RELAY_MAGIC) != 0 || in[4] != RD_RELAY_VERSION ||
        in[5] < RD_RELAY_KIND_CONTROL || in[5] > RD_RELAY_KIND_ACCEPT) {
        return RD_ERR_PROTOCOL;
    }
    *kind = (rd_relay_kind)in[5];
    return RD_OK;
}

rd_err rd_relay_write_connect(const char *id, uint8_t out[RD_RELAY_CONNECT_SIZE])
{
    char canon[RD_ID_STR_SIZE];
    /* Só aceita a forma canônica: o servidor compara IDs como texto exato. */
    if (id == NULL || !rd_id_normalize(id, canon) || strcmp(canon, id) != 0) {
        return RD_ERR_INVALID_ARG;
    }
    rd_relay_write_preamble(RD_RELAY_KIND_CONNECT, out);
    memcpy(out + RD_RELAY_PREAMBLE_SIZE, id, RD_RELAY_ID_LEN);
    return RD_OK;
}

rd_err rd_relay_read_id(const uint8_t in[RD_RELAY_ID_LEN], char id[RD_ID_STR_SIZE])
{
    char raw[RD_ID_STR_SIZE];
    memcpy(raw, in, RD_RELAY_ID_LEN);
    raw[RD_RELAY_ID_LEN] = '\0';
    /* Vem da rede: exige exatamente a forma canônica (nada de normalizar dados hostis). */
    if (memchr(in, '\0', RD_RELAY_ID_LEN) != NULL || !rd_id_normalize(raw, id) || strcmp(raw, id) != 0) {
        return RD_ERR_PROTOCOL;
    }
    return RD_OK;
}

void rd_relay_write_accept(const uint8_t token[RD_RELAY_TOKEN_SIZE], uint8_t out[RD_RELAY_ACCEPT_SIZE])
{
    rd_relay_write_preamble(RD_RELAY_KIND_ACCEPT, out);
    memcpy(out + RD_RELAY_PREAMBLE_SIZE, token, RD_RELAY_TOKEN_SIZE);
}

rd_err rd_relay_write_ctrl(rd_relay_msg type, const uint8_t *payload, size_t len, uint8_t *out,
                           size_t cap, size_t *out_len)
{
    if (len > RD_RELAY_CTRL_MAX || (len > 0 && payload == NULL) || out == NULL || out_len == NULL ||
        cap < RD_RELAY_CTRL_HEADER + len) {
        return RD_ERR_INVALID_ARG;
    }
    out[0] = (uint8_t)type;
    rd_put_u16le(out + 1, (uint16_t)len);
    if (len > 0) {
        memcpy(out + RD_RELAY_CTRL_HEADER, payload, len);
    }
    *out_len = RD_RELAY_CTRL_HEADER + len;
    return RD_OK;
}

rd_err rd_relay_read_ctrl_header(const uint8_t in[RD_RELAY_CTRL_HEADER], uint8_t *type, size_t *len)
{
    size_t n = rd_get_u16le(in + 1);
    if (n > RD_RELAY_CTRL_MAX) {
        return RD_ERR_PROTOCOL;   /* mensagem de controle nunca é grande: tamanho absurdo = ataque/bug */
    }
    *type = in[0];
    *len = n;
    return RD_OK;
}

/* Endereço: u8 tamanho + bytes (sem '\0'). Só ASCII imprimível. */
static rd_err put_addr(const char *addr, uint8_t *out, size_t cap, size_t *pos)
{
    size_t n = strlen(addr);
    if (n >= RD_RELAY_ADDR_MAX || *pos + 1 + n > cap) {
        return RD_ERR_INVALID_ARG;
    }
    out[(*pos)++] = (uint8_t)n;
    memcpy(out + *pos, addr, n);
    *pos += n;
    return RD_OK;
}

static rd_err get_addr(const uint8_t *in, size_t len, size_t pos, char addr[RD_RELAY_ADDR_MAX])
{
    if (pos >= len) {
        return RD_ERR_PROTOCOL;
    }
    size_t n = in[pos++];
    if (n >= RD_RELAY_ADDR_MAX || pos + n != len) {   /* tamanho EXATO: nada sobrando */
        return RD_ERR_PROTOCOL;
    }
    for (size_t i = 0; i < n; i++) {
        if (in[pos + i] < 0x20 || in[pos + i] > 0x7E) {
            return RD_ERR_PROTOCOL;
        }
    }
    memcpy(addr, in + pos, n);
    addr[n] = '\0';
    return RD_OK;
}

rd_err rd_relay_pack_registered(const char *id, const char *addr, uint8_t *out, size_t cap,
                                size_t *len)
{
    if (id == NULL || addr == NULL || out == NULL || len == NULL || strlen(id) != RD_RELAY_ID_LEN ||
        cap < RD_RELAY_ID_LEN) {
        return RD_ERR_INVALID_ARG;
    }
    memcpy(out, id, RD_RELAY_ID_LEN);
    size_t pos = RD_RELAY_ID_LEN;
    rd_err err = put_addr(addr, out, cap, &pos);
    *len = pos;
    return err;
}

rd_err rd_relay_unpack_registered(const uint8_t *in, size_t len, char id[RD_ID_STR_SIZE],
                                  char addr[RD_RELAY_ADDR_MAX])
{
    if (len < RD_RELAY_ID_LEN) {
        return RD_ERR_PROTOCOL;
    }
    rd_err err = rd_relay_read_id(in, id);
    return err == RD_OK ? get_addr(in, len, RD_RELAY_ID_LEN, addr) : err;
}

rd_err rd_relay_pack_incoming(const uint8_t token[RD_RELAY_TOKEN_SIZE], const char *addr,
                              uint8_t *out, size_t cap, size_t *len)
{
    if (token == NULL || addr == NULL || out == NULL || len == NULL || cap < RD_RELAY_TOKEN_SIZE) {
        return RD_ERR_INVALID_ARG;
    }
    memcpy(out, token, RD_RELAY_TOKEN_SIZE);
    size_t pos = RD_RELAY_TOKEN_SIZE;
    rd_err err = put_addr(addr, out, cap, &pos);
    *len = pos;
    return err;
}

rd_err rd_relay_unpack_incoming(const uint8_t *in, size_t len, uint8_t token[RD_RELAY_TOKEN_SIZE],
                                char addr[RD_RELAY_ADDR_MAX])
{
    if (len < RD_RELAY_TOKEN_SIZE) {
        return RD_ERR_PROTOCOL;
    }
    memcpy(token, in, RD_RELAY_TOKEN_SIZE);
    return get_addr(in, len, RD_RELAY_TOKEN_SIZE, addr);
}
