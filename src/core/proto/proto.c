#include "rd/proto/proto.h"

#include <stdint.h>

enum {
    HELLO_PAYLOAD = 4 + 2 + 1 + 8,   /* magic, version, role, caps */
    SCREEN_PAYLOAD = 2 + 2,
    MOUSE_PAYLOAD = 2 + 2 + 1 + 2,
    KEY_PAYLOAD = 2 + 2 + 1,
    ACK_PAYLOAD = 4,
    FRAME_PREFIX = 4 + 2,            /* frame_id, tile_count */
    TILE_PREFIX = 2 * 4 + 1 + 4      /* x, y, w, h, encoding, size */
};

/* --- Cabeçalho ----------------------------------------------------------- */

void rd_proto_header_encode(const rd_msg_header *h, uint8_t out[RD_PROTO_HEADER_SIZE])
{
    out[0] = h->version;
    out[1] = h->channel;
    rd_put_u16le(out + 2, h->type);
    rd_put_u32le(out + 4, h->length);
}

rd_err rd_proto_header_decode(const uint8_t in[RD_PROTO_HEADER_SIZE], rd_msg_header *out)
{
    out->version = in[0];
    out->channel = in[1];
    out->type = rd_get_u16le(in + 2);
    out->length = rd_get_u32le(in + 4);
    if (out->version != RD_PROTO_VERSION || out->length > RD_PROTO_MAX_PAYLOAD) {
        return RD_ERR_PROTOCOL;
    }
    return RD_OK;
}

/* Escreve o cabeçalho de uma mensagem de payload fixo. */
static void rd_write_header(rd_writer *w, rd_channel ch, rd_msg_type type, uint32_t len)
{
    uint8_t *p = rd_writer_take(w, RD_PROTO_HEADER_SIZE);
    if (p != NULL) {
        rd_proto_header_encode(&(rd_msg_header){ RD_PROTO_VERSION, (uint8_t)ch, (uint16_t)type, len }, p);
    }
}

/* Conclusão comum aos writers: erro se não coube, senão devolve o tamanho. */
static rd_err rd_finish(const rd_writer *w, size_t *out_len)
{
    if (w->failed) {
        return RD_ERR_FULL;
    }
    *out_len = w->pos;
    return RD_OK;
}

/* Conclusão comum aos readers: o payload precisa ter o tamanho EXATO. */
static rd_err rd_finish_read(const rd_reader *r)
{
    return (r->failed || r->pos != r->len) ? RD_ERR_PROTOCOL : RD_OK;
}

/* --- HELLO --------------------------------------------------------------- */

rd_err rd_proto_write_hello(const rd_msg_hello *m, uint8_t *buf, size_t cap, size_t *out_len)
{
    rd_writer w = rd_writer_init(buf, cap);
    rd_write_header(&w, RD_CH_CONTROL, RD_MSG_HELLO, HELLO_PAYLOAD);
    rd_write_u32(&w, RD_PROTO_MAGIC);
    rd_write_u16(&w, m->version);
    rd_write_u8(&w, m->role);
    rd_write_u64(&w, m->caps);
    return rd_finish(&w, out_len);
}

rd_err rd_proto_read_hello(const uint8_t *p, size_t len, rd_msg_hello *out)
{
    rd_reader r = rd_reader_init(p, len);
    uint32_t magic = rd_read_u32(&r);
    out->version = rd_read_u16(&r);
    out->role = rd_read_u8(&r);
    out->caps = rd_read_u64(&r);
    if (rd_finish_read(&r) != RD_OK || magic != RD_PROTO_MAGIC) {
        return RD_ERR_PROTOCOL;
    }
    return RD_OK;
}

/* --- SCREEN_INFO ---------------------------------------------------------- */

rd_err rd_proto_write_screen(const rd_msg_screen *m, uint8_t *buf, size_t cap, size_t *out_len)
{
    rd_writer w = rd_writer_init(buf, cap);
    rd_write_header(&w, RD_CH_VIDEO, RD_MSG_SCREEN_INFO, SCREEN_PAYLOAD);
    rd_write_u16(&w, m->width);
    rd_write_u16(&w, m->height);
    return rd_finish(&w, out_len);
}

rd_err rd_proto_read_screen(const uint8_t *p, size_t len, rd_msg_screen *out)
{
    rd_reader r = rd_reader_init(p, len);
    out->width = rd_read_u16(&r);
    out->height = rd_read_u16(&r);
    if (rd_finish_read(&r) != RD_OK ||
        out->width == 0 || out->height == 0 ||
        out->width > RD_MAX_SCREEN_DIM || out->height > RD_MAX_SCREEN_DIM) {
        return RD_ERR_PROTOCOL;
    }
    return RD_OK;
}

/* --- MOUSE / KEY ---------------------------------------------------------- */

rd_err rd_proto_write_mouse(const rd_msg_mouse *m, uint8_t *buf, size_t cap, size_t *out_len)
{
    rd_writer w = rd_writer_init(buf, cap);
    rd_write_header(&w, RD_CH_INPUT, RD_MSG_MOUSE, MOUSE_PAYLOAD);
    rd_write_u16(&w, m->x);
    rd_write_u16(&w, m->y);
    rd_write_u8(&w, m->action);
    rd_write_u16(&w, (uint16_t)m->wheel);   /* complemento de 2: conversão definida */
    return rd_finish(&w, out_len);
}

rd_err rd_proto_read_mouse(const uint8_t *p, size_t len, rd_msg_mouse *out)
{
    rd_reader r = rd_reader_init(p, len);
    out->x = rd_read_u16(&r);
    out->y = rd_read_u16(&r);
    out->action = rd_read_u8(&r);
    uint16_t wheel = rd_read_u16(&r);
    /* u16 -> i16 sem depender de comportamento definido pela implementação. */
    out->wheel = wheel <= INT16_MAX ? (int16_t)wheel : (int16_t)((int32_t)wheel - 65536);
    if (rd_finish_read(&r) != RD_OK || out->action >= RD_MOUSE_ACTION_COUNT_) {
        return RD_ERR_PROTOCOL;
    }
    return RD_OK;
}

rd_err rd_proto_write_key(const rd_msg_key *m, uint8_t *buf, size_t cap, size_t *out_len)
{
    rd_writer w = rd_writer_init(buf, cap);
    rd_write_header(&w, RD_CH_INPUT, RD_MSG_KEY, KEY_PAYLOAD);
    rd_write_u16(&w, m->scan);
    rd_write_u16(&w, m->vk);
    rd_write_u8(&w, m->flags);
    return rd_finish(&w, out_len);
}

rd_err rd_proto_read_key(const uint8_t *p, size_t len, rd_msg_key *out)
{
    rd_reader r = rd_reader_init(p, len);
    out->scan = rd_read_u16(&r);
    out->vk = rd_read_u16(&r);
    out->flags = rd_read_u8(&r);
    if (rd_finish_read(&r) != RD_OK ||
        (out->flags & ~(RD_KEY_FLAG_DOWN | RD_KEY_FLAG_EXTENDED)) != 0) {
        return RD_ERR_PROTOCOL;
    }
    return RD_OK;
}

/* --- ACK / BYE ------------------------------------------------------------ */

rd_err rd_proto_write_ack(uint32_t frame_id, uint8_t *buf, size_t cap, size_t *out_len)
{
    rd_writer w = rd_writer_init(buf, cap);
    rd_write_header(&w, RD_CH_VIDEO, RD_MSG_VIDEO_ACK, ACK_PAYLOAD);
    rd_write_u32(&w, frame_id);
    return rd_finish(&w, out_len);
}

rd_err rd_proto_read_ack(const uint8_t *p, size_t len, uint32_t *frame_id)
{
    rd_reader r = rd_reader_init(p, len);
    *frame_id = rd_read_u32(&r);
    return rd_finish_read(&r);
}

rd_err rd_proto_write_bye(uint8_t *buf, size_t cap, size_t *out_len)
{
    rd_writer w = rd_writer_init(buf, cap);
    rd_write_header(&w, RD_CH_CONTROL, RD_MSG_BYE, 0);
    return rd_finish(&w, out_len);
}

rd_err rd_proto_write_keyframe_req(uint8_t *buf, size_t cap, size_t *out_len)
{
    rd_writer w = rd_writer_init(buf, cap);
    rd_write_header(&w, RD_CH_VIDEO, RD_MSG_KEYFRAME_REQ, 0);
    return rd_finish(&w, out_len);
}

/* --- VIDEO_H264 ----------------------------------------------------------- */

rd_err rd_proto_h264_prefix(uint8_t *buf, size_t cap, uint32_t frame_id, bool key, size_t data_len)
{
    const size_t payload_fixed = RD_PROTO_H264_PREFIX - RD_PROTO_HEADER_SIZE;
    if (data_len == 0 || data_len > RD_PROTO_MAX_PAYLOAD - payload_fixed ||
        cap < RD_PROTO_H264_PREFIX + data_len) {
        return RD_ERR_INVALID_ARG;
    }
    rd_writer w = rd_writer_init(buf, RD_PROTO_H264_PREFIX);
    rd_write_header(&w, RD_CH_VIDEO, RD_MSG_VIDEO_H264, (uint32_t)(payload_fixed + data_len));
    rd_write_u32(&w, frame_id);
    rd_write_u8(&w, key ? RD_H264_FLAG_KEY : 0u);
    return w.failed ? RD_ERR_FULL : RD_OK;
}

rd_err rd_proto_read_h264(const uint8_t *p, size_t len, uint32_t *frame_id, bool *key,
                          const uint8_t **data, size_t *data_len)
{
    rd_reader r = rd_reader_init(p, len);
    *frame_id = rd_read_u32(&r);
    uint8_t flags = rd_read_u8(&r);
    /* Flags desconhecidas = mensagem de outra versão/malformada: recusa. */
    if (r.failed || r.pos >= r.len || (flags & ~RD_H264_FLAG_KEY) != 0) {
        return RD_ERR_PROTOCOL;
    }
    *key = (flags & RD_H264_FLAG_KEY) != 0;
    *data = p + r.pos;
    *data_len = r.len - r.pos;
    return RD_OK;
}

/* --- VIDEO_FRAME: escrita ------------------------------------------------- */

size_t rd_proto_frame_max_size(uint32_t width, uint32_t height)
{
    return RD_PROTO_HEADER_SIZE + FRAME_PREFIX +
           rd_tiles_grid_count(width, height) * TILE_PREFIX +
           (size_t)width * height * RD_BYTES_PER_PIXEL;
}

rd_err rd_proto_frame_begin(rd_frame_builder *b, uint8_t *buf, size_t cap, uint32_t frame_id)
{
    b->w = rd_writer_init(buf, cap);
    b->tile_pos = SIZE_MAX;
    b->count = 0;
    rd_writer_take(&b->w, RD_PROTO_HEADER_SIZE);   /* preenchido em frame_end */
    rd_write_u32(&b->w, frame_id);
    rd_write_u16(&b->w, 0);                         /* contagem: corrigida no fim */
    return b->w.failed ? RD_ERR_FULL : RD_OK;
}

uint8_t *rd_proto_frame_tile_reserve(rd_frame_builder *b, rd_rect rect, size_t max_bytes)
{
    if (b->w.failed || b->tile_pos != SIZE_MAX || b->count == UINT16_MAX ||
        max_bytes > b->w.cap - b->w.pos || TILE_PREFIX > b->w.cap - b->w.pos - max_bytes) {
        b->w.failed = true;
        return NULL;
    }
    b->tile_pos = b->w.pos;
    uint8_t *p = b->w.buf + b->w.pos;
    rd_put_u16le(p + 0, rect.x);
    rd_put_u16le(p + 2, rect.y);
    rd_put_u16le(p + 4, rect.w);
    rd_put_u16le(p + 6, rect.h);
    return p + TILE_PREFIX;   /* encoding e size são escritos no commit */
}

rd_err rd_proto_frame_tile_commit(rd_frame_builder *b, rd_tile_encoding enc, size_t bytes)
{
    if (b->w.failed || b->tile_pos == SIZE_MAX || bytes > UINT32_MAX ||
        bytes > b->w.cap - b->tile_pos - TILE_PREFIX) {
        b->w.failed = true;
        return RD_ERR_INVALID_ARG;
    }
    uint8_t *p = b->w.buf + b->tile_pos;
    p[8] = (uint8_t)enc;
    rd_put_u32le(p + 9, (uint32_t)bytes);
    b->w.pos = b->tile_pos + TILE_PREFIX + bytes;
    b->tile_pos = SIZE_MAX;
    b->count++;
    return RD_OK;
}

rd_err rd_proto_frame_end(rd_frame_builder *b, size_t *out_len)
{
    if (b->w.failed || b->tile_pos != SIZE_MAX) {
        return RD_ERR_FULL;
    }
    size_t payload = b->w.pos - RD_PROTO_HEADER_SIZE;
    if (payload > RD_PROTO_MAX_PAYLOAD) {
        return RD_ERR_OVERFLOW;
    }
    rd_proto_header_encode(&(rd_msg_header){ RD_PROTO_VERSION, RD_CH_VIDEO, RD_MSG_VIDEO_FRAME,
                                             (uint32_t)payload }, b->w.buf);
    rd_put_u16le(b->w.buf + RD_PROTO_HEADER_SIZE + 4, b->count);
    *out_len = b->w.pos;
    return RD_OK;
}

/* --- VIDEO_FRAME: leitura ------------------------------------------------- */

rd_err rd_proto_frame_read_begin(rd_reader *r, uint32_t *frame_id, uint16_t *count)
{
    *frame_id = rd_read_u32(r);
    *count = rd_read_u16(r);
    return r->failed ? RD_ERR_PROTOCOL : RD_OK;
}

rd_err rd_proto_frame_read_tile(rd_reader *r, uint32_t screen_w, uint32_t screen_h, rd_tile_view *out)
{
    out->rect.x = rd_read_u16(r);
    out->rect.y = rd_read_u16(r);
    out->rect.w = rd_read_u16(r);
    out->rect.h = rd_read_u16(r);
    out->encoding = rd_read_u8(r);
    out->size = rd_read_u32(r);
    out->data = rd_reader_take(r, out->size);
    if (r->failed) {
        return RD_ERR_PROTOCOL;
    }

    const rd_rect *t = &out->rect;
    /* Somas feitas em uint32_t: não estouram, já que cada campo é u16. */
    bool in_bounds = t->w > 0 && t->h > 0 &&
                     t->w <= RD_TILE_SIZE && t->h <= RD_TILE_SIZE &&
                     (uint32_t)t->x + t->w <= screen_w &&
                     (uint32_t)t->y + t->h <= screen_h;
    bool size_ok = (out->encoding == RD_TILE_RAW && out->size == rd_rect_bytes(*t)) ||
                   (out->encoding == RD_TILE_XPRESS && out->size > 0 && out->size < rd_rect_bytes(*t));
    return (in_bounds && size_ok) ? RD_OK : RD_ERR_PROTOCOL;
}
