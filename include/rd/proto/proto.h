#ifndef RD_PROTO_PROTO_H
#define RD_PROTO_PROTO_H

/*
 * Protocolo de sessão RDesk v2 (sempre dentro de TLS 1.3, desde o M2).
 *
 * Recursos novos entram por CAPACIDADE (bitset do HELLO), não por versão:
 * o H.264 do M3 só é usado se os dois lados anunciam RD_CAP_VIDEO_H264.
 * Um viewer M2 continua funcionando com um host M3 (recebe tiles).
 *
 * Toda mensagem = cabeçalho fixo de 8 bytes + payload, tudo little-endian:
 *
 *   u8 version | u8 channel | u16 type | u32 length (bytes do payload)
 *
 * Regras de segurança do parser (tudo que vem da rede é hostil):
 *   - length acima de RD_PROTO_MAX_PAYLOAD derruba a conexão;
 *   - cada decoder exige o tamanho EXATO do payload;
 *   - tiles são validados contra a resolução atual antes de qualquer cópia.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "rd/base/bytes.h"
#include "rd/base/err.h"
#include "rd/codec/tiles.h"

enum {
    RD_PROTO_VERSION = 2,        /* v2 (M2): tudo dentro de TLS 1.3 */
    RD_PROTO_HEADER_SIZE = 8,
    RD_DEFAULT_PORT = 47070
};

#define RD_PROTO_MAGIC       0x4B534452u            /* "RDSK" em little-endian */
#define RD_PROTO_MAX_PAYLOAD (64u * 1024u * 1024u)  /* cabe um frame 4K sem compressão */

typedef enum rd_channel {
    RD_CH_CONTROL = 0,
    RD_CH_VIDEO = 1,
    RD_CH_INPUT = 2
} rd_channel;

typedef enum rd_msg_type {
    RD_MSG_HELLO = 1,
    RD_MSG_SCREEN_INFO = 2,
    RD_MSG_VIDEO_FRAME = 3,
    RD_MSG_VIDEO_ACK = 4,
    RD_MSG_MOUSE = 5,
    RD_MSG_KEY = 6,
    RD_MSG_BYE = 7,
    RD_MSG_VIDEO_H264 = 8,      /* host -> viewer: um frame H.264 (M3) */
    RD_MSG_KEYFRAME_REQ = 9,    /* viewer -> host: "mande um keyframe" (M3) */
    RD_MSG_MONITOR_LIST = 10,   /* host -> viewer: telas disponíveis e a atual */
    RD_MSG_MONITOR_SELECT = 11, /* viewer -> host: "mostre a tela N" */
    RD_MSG_AUTH = 12,           /* viewer -> host: senha do acesso não supervisionado */
    RD_MSG_AUTH_RESULT = 13     /* host -> viewer: resultado da senha */
} rd_msg_type;

typedef enum rd_role {
    RD_ROLE_HOST = 1,     /* máquina controlada */
    RD_ROLE_VIEWER = 2    /* máquina que controla */
} rd_role;

/* Capacidades negociadas no HELLO (bitset). Uma feature só é usada se os dois lados a anunciam. */
#define RD_CAP_VIDEO_TILES (1ull << 0)
#define RD_CAP_INPUT_MOUSE (1ull << 1)
#define RD_CAP_INPUT_KEY   (1ull << 2)
#define RD_CAP_VIDEO_H264  (1ull << 3)   /* M3: o viewer sabe decodificar H.264 */
#define RD_CAP_MULTI_MONITOR (1ull << 4) /* sabe listar/trocar de tela */
/* No HELLO do viewer: "logo depois deste HELLO vem um RD_MSG_AUTH com senha". */
#define RD_CAP_AUTH_PASSWORD (1ull << 5)

enum {
    RD_MAX_MONITORS = 16,
    RD_MAX_PASSWORD = 128         /* bytes UTF-8 */
};

typedef struct rd_monitor_info {
    int32_t x, y;                 /* posição no desktop virtual (pode ser negativa) */
    uint16_t w, h;
    bool primary;
} rd_monitor_info;

typedef struct rd_msg_monitors {
    uint8_t count;                /* 1..RD_MAX_MONITORS */
    uint8_t current;              /* índice da tela sendo transmitida */
    rd_monitor_info mon[RD_MAX_MONITORS];
} rd_msg_monitors;

typedef enum rd_auth_status {
    RD_AUTH_OK = 0,               /* senha certa: sessão começa sem pedir aceite */
    RD_AUTH_WRONG = 1,            /* senha errada: o host fecha a conexão */
    RD_AUTH_LOCKED = 2,           /* muitas tentativas erradas: bloqueado por um tempo */
    RD_AUTH_DISABLED = 3,         /* acesso não supervisionado desligado: cai no pedido de aceite */
    RD_AUTH_STATUS_COUNT_
} rd_auth_status;

/* VIDEO_H264: payload = u32 frame_id | u8 flags | bitstream Annex B (resto). */
#define RD_H264_FLAG_KEY   0x01u
enum { RD_PROTO_H264_PREFIX = RD_PROTO_HEADER_SIZE + 4 + 1 };

typedef enum rd_tile_encoding {
    RD_TILE_RAW = 0,
    RD_TILE_XPRESS = 1    /* Windows Compression API, algoritmo XPRESS em modo raw */
} rd_tile_encoding;

typedef enum rd_mouse_action {
    RD_MOUSE_MOVE = 0,
    RD_MOUSE_LEFT_DOWN, RD_MOUSE_LEFT_UP,
    RD_MOUSE_RIGHT_DOWN, RD_MOUSE_RIGHT_UP,
    RD_MOUSE_MIDDLE_DOWN, RD_MOUSE_MIDDLE_UP,
    RD_MOUSE_WHEEL,
    RD_MOUSE_ACTION_COUNT_
} rd_mouse_action;

#define RD_KEY_FLAG_DOWN     0x01u
#define RD_KEY_FLAG_EXTENDED 0x02u

typedef struct rd_msg_header {
    uint8_t version;
    uint8_t channel;
    uint16_t type;
    uint32_t length;
} rd_msg_header;

typedef struct rd_msg_hello {
    uint16_t version;
    uint8_t role;
    uint64_t caps;
} rd_msg_hello;

typedef struct rd_msg_screen {
    uint16_t width;
    uint16_t height;
} rd_msg_screen;

typedef struct rd_msg_mouse {
    uint16_t x, y;      /* em pixels da tela do host */
    uint8_t action;     /* rd_mouse_action */
    int16_t wheel;      /* só para RD_MOUSE_WHEEL (múltiplos de 120) */
} rd_msg_mouse;

typedef struct rd_msg_key {
    uint16_t scan;      /* scan code: independente do layout de teclado */
    uint16_t vk;        /* virtual key: fallback quando não há scan code */
    uint8_t flags;      /* RD_KEY_FLAG_* */
} rd_msg_key;

/* Visão de um tile dentro de um VIDEO_FRAME recebido (aponta para o buffer da mensagem). */
typedef struct rd_tile_view {
    rd_rect rect;
    uint8_t encoding;
    uint32_t size;
    const uint8_t *data;
} rd_tile_view;

/* --- Cabeçalho ----------------------------------------------------------- */
void   rd_proto_header_encode(const rd_msg_header *h, uint8_t out[RD_PROTO_HEADER_SIZE]);
rd_err rd_proto_header_decode(const uint8_t in[RD_PROTO_HEADER_SIZE], rd_msg_header *out);

/* --- Mensagens pequenas: escrevem cabeçalho + payload em buf ---------- */
rd_err rd_proto_write_hello(const rd_msg_hello *m, uint8_t *buf, size_t cap, size_t *out_len);
rd_err rd_proto_write_screen(const rd_msg_screen *m, uint8_t *buf, size_t cap, size_t *out_len);
rd_err rd_proto_write_mouse(const rd_msg_mouse *m, uint8_t *buf, size_t cap, size_t *out_len);
rd_err rd_proto_write_key(const rd_msg_key *m, uint8_t *buf, size_t cap, size_t *out_len);
rd_err rd_proto_write_ack(uint32_t frame_id, uint8_t *buf, size_t cap, size_t *out_len);
rd_err rd_proto_write_bye(uint8_t *buf, size_t cap, size_t *out_len);
rd_err rd_proto_write_keyframe_req(uint8_t *buf, size_t cap, size_t *out_len);

/* Telas e senha. A senha NUNCA vai fora do TLS (todo o protocolo é dentro dele). */
rd_err rd_proto_write_monitors(const rd_msg_monitors *m, uint8_t *buf, size_t cap, size_t *out_len);
rd_err rd_proto_read_monitors(const uint8_t *p, size_t len, rd_msg_monitors *out);
rd_err rd_proto_write_monitor_select(uint8_t index, uint8_t *buf, size_t cap, size_t *out_len);
rd_err rd_proto_read_monitor_select(const uint8_t *p, size_t len, uint8_t *index);
/* password: UTF-8, 1..RD_MAX_PASSWORD bytes (sem terminador na rede). */
rd_err rd_proto_write_auth(const char *password, size_t len, uint8_t *buf, size_t cap, size_t *out_len);
/* Copia a senha para out (cap >= RD_MAX_PASSWORD + 1) e termina com '\0'. */
rd_err rd_proto_read_auth(const uint8_t *p, size_t len, char *out, size_t cap);
rd_err rd_proto_write_auth_result(rd_auth_status st, uint8_t *buf, size_t cap, size_t *out_len);
rd_err rd_proto_read_auth_result(const uint8_t *p, size_t len, rd_auth_status *out);

/*
 * VIDEO_H264 sem cópia extra: o encoder escreve o bitstream direto em
 * buf + RD_PROTO_H264_PREFIX; depois esta função preenche o prefixo
 * (cabeçalho + frame_id + flags). Mensagem final = RD_PROTO_H264_PREFIX + data_len.
 */
rd_err rd_proto_h264_prefix(uint8_t *buf, size_t cap, uint32_t frame_id, bool key, size_t data_len);
/* Decodifica o payload: *data aponta para dentro de p (sem cópia). */
rd_err rd_proto_read_h264(const uint8_t *p, size_t len, uint32_t *frame_id, bool *key,
                          const uint8_t **data, size_t *data_len);

/* --- Decoders de payload (sem o cabeçalho) ----------------------------- */
rd_err rd_proto_read_hello(const uint8_t *p, size_t len, rd_msg_hello *out);
rd_err rd_proto_read_screen(const uint8_t *p, size_t len, rd_msg_screen *out);
rd_err rd_proto_read_mouse(const uint8_t *p, size_t len, rd_msg_mouse *out);
rd_err rd_proto_read_key(const uint8_t *p, size_t len, rd_msg_key *out);
rd_err rd_proto_read_ack(const uint8_t *p, size_t len, uint32_t *frame_id);

/* --- VIDEO_FRAME: construção incremental, sem cópias extras -------------
 *
 *   rd_frame_builder b;
 *   rd_proto_frame_begin(&b, buf, cap, frame_id);
 *   uint8_t *dst = rd_proto_frame_tile_reserve(&b, rect, max_bytes);  // escreva até max_bytes
 *   rd_proto_frame_tile_commit(&b, RD_TILE_XPRESS, bytes_escritos);
 *   rd_proto_frame_end(&b, &msg_len);   // msg pronta em buf[0..msg_len)
 */
typedef struct rd_frame_builder {
    rd_writer w;
    size_t tile_pos;     /* início do tile reservado (SIZE_MAX = nenhum) */
    uint16_t count;
} rd_frame_builder;

rd_err   rd_proto_frame_begin(rd_frame_builder *b, uint8_t *buf, size_t cap, uint32_t frame_id);
uint8_t *rd_proto_frame_tile_reserve(rd_frame_builder *b, rd_rect rect, size_t max_bytes);
rd_err   rd_proto_frame_tile_commit(rd_frame_builder *b, rd_tile_encoding enc, size_t bytes);
rd_err   rd_proto_frame_end(rd_frame_builder *b, size_t *out_len);

/* Tamanho máximo de um VIDEO_FRAME com `tiles` tiles cobrindo w x h sem compressão. */
size_t rd_proto_frame_max_size(uint32_t width, uint32_t height);

rd_err rd_proto_frame_read_begin(rd_reader *r, uint32_t *frame_id, uint16_t *count);
/* Valida o tile contra a tela (screen_w x screen_h) antes de devolvê-lo. */
rd_err rd_proto_frame_read_tile(rd_reader *r, uint32_t screen_w, uint32_t screen_h, rd_tile_view *out);

#endif /* RD_PROTO_PROTO_H */
