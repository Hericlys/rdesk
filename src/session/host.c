#include "rd/session/host.h"

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

#include <stdio.h>

#include "msg_io.h"
#include "relay_client.h"
#include "rd/base/log.h"
#include "rd/codec/color.h"
#include "rd/codec/tiles.h"
#include "rd/crypto/tls.h"
#include "rd/platform/capture.h"
#include "rd/platform/compress.h"
#include "rd/platform/h264.h"
#include "rd/platform/input.h"
#include "rd/platform/net.h"
#include "rd/platform/thread.h"
#include "rd/proto/proto.h"

#define RD_HOST_CAPS (RD_CAP_VIDEO_TILES | RD_CAP_VIDEO_H264 | RD_CAP_INPUT_MOUSE | \
                      RD_CAP_INPUT_KEY | RD_CAP_MULTI_MONITOR)

enum {
    RD_FPS = 30,
    RD_FRAME_INTERVAL_MS = 1000 / RD_FPS,
    /* Depois de uma mudança, mais N frames mesmo com a tela parada: o H.264 é
     * com perdas e esses frames extras "refinam" a imagem até o texto ficar
     * nítido. Sem isso, a última imagem enviada ficaria levemente borrada. */
    RD_SETTLE_FRAMES = 10,
    RD_TLS_HANDSHAKE_MS = 10000,
    /* Do fim do TLS até o HELLO: o usuário do viewer pode estar conferindo o
     * nosso ID num diálogo. Passado isso, desistimos da conexão. */
    RD_HELLO_TIMEOUT_MS = 120000,
    RD_AUTH_TIMEOUT_MS = 10000,
    RD_ACCEPT_POLL_MS = 250,
    RD_MONITOR_POLL_MS = 3000,   /* revarre as telas (monitor plugado/desplugado) */
    /* Bloqueio por senha errada: 5 erros seguidos -> 60 s, dobrando a cada
     * novo bloqueio até 15 min. Junto com o PBKDF2 lento, inviabiliza adivinhar. */
    RD_AUTH_MAX_FAILURES = 5,
    RD_AUTH_LOCK_MS = 60000,
    RD_AUTH_LOCK_MAX_MS = 15 * 60000,
    /* Cano do servidor esperando na caixa de entrada há mais que isso: o
     * viewer já desistiu (o handshake dele tem 10 s). */
    RD_PENDING_MAX_AGE_MS = 8000
};

struct rd_host {
    rd_socket *listener;
    rd_thread *thread;
    const rd_identity *id;       /* emprestada; vive até rd_host_stop() */
    rd_host_callbacks cb;
    atomic_bool stopping;        /* pedido para encerrar o host inteiro */
    atomic_bool session_stop;    /* pedido para encerrar só a sessão atual */
    rd_mutex *lock;              /* protege session_tls (só o ponteiro) */
    rd_tls *session_tls;         /* referência emprestada, só para shutdown */
    /* Bloqueio de senha: só a thread do host mexe (sem sincronização). */
    unsigned auth_failures;
    uint32_t auth_lock_ms;
    uint64_t auth_locked_until;

    /* --- Plantão no servidor (M4) ---
     * O agente entrega canos de viewers numa "caixa de entrada" de 1 lugar;
     * a thread do host a esvazia entre um accept e outro. pend_lock protege só
     * os três campos pend_* (copiar um ponteiro e um texto). */
    rd_relay_agent *agent;            /* só a thread que chama set_relay/stop */
    char relay_server[256];           /* escrito antes de o agente existir */
    rd_mutex *pend_lock;
    rd_socket *pend_sock;
    char pend_peer[RD_NET_ADDR_MAX];
    uint64_t pend_time;
    atomic_bool busy;                 /* atendendo uma conexão (pedido ou sessão) */
};

/* --- Thread de recepção da sessão ---------------------------------------
 * Recebe input e ACKs enquanto a thread da sessão captura e envia vídeo.
 * A conexão TLS aceita um receptor + remetentes simultâneos (crypto/tls.h). */
typedef struct rd_host_rx {
    rd_tls *tls;
    rd_event *ack;
    /* Tela transmitida agora (para posicionar o mouse). Escrita pela sessão ao
     * trocar de tela, lida aqui a cada evento de mouse: mon_lock protege os
     * 4 campos juntos (um rect "meio velho, meio novo" mandaria o clique para
     * o lugar errado). Seção crítica = copiar 12 bytes. */
    rd_mutex *mon_lock;
    rd_monitor_info mon;
    atomic_bool want_key;        /* o viewer pediu keyframe (decoder perdeu o fio) */
    atomic_int want_monitor;     /* -1 = nada; senão índice pedido pelo viewer */
    atomic_bool done;
    rd_err err;                  /* escrito só por esta thread; lido após o join */
} rd_host_rx;

static void rd_rx_set_monitor(rd_host_rx *rx, const rd_monitor_info *mon)
{
    rd_mutex_lock(rx->mon_lock);
    rx->mon = *mon;
    rd_mutex_unlock(rx->mon_lock);
}

static int rd_host_rx_thread(void *arg)
{
    rd_host_rx *rx = arg;
    uint8_t buf[64];   /* input é minúsculo: qualquer coisa maior é ataque/bug */
    rd_msg_header hdr;

    for (;;) {
        rd_err err = rd_msg_recv(rx->tls, &hdr, buf, sizeof buf, 0);
        if (err != RD_OK) {
            rx->err = err;
            break;
        }
        if (hdr.type == RD_MSG_MOUSE) {
            rd_msg_mouse m;
            if ((err = rd_proto_read_mouse(buf, hdr.length, &m)) != RD_OK) {
                rx->err = err;
                break;
            }
            rd_mutex_lock(rx->mon_lock);
            rd_monitor_info mon = rx->mon;
            rd_mutex_unlock(rx->mon_lock);
            rd_input_mouse(&m, &mon);   /* SendInput fora do lock */
        } else if (hdr.type == RD_MSG_KEY) {
            rd_msg_key k;
            if ((err = rd_proto_read_key(buf, hdr.length, &k)) != RD_OK) {
                rx->err = err;
                break;
            }
            rd_input_key(&k);
        } else if (hdr.type == RD_MSG_VIDEO_ACK) {
            rd_event_set(rx->ack);
        } else if (hdr.type == RD_MSG_KEYFRAME_REQ) {
            atomic_store(&rx->want_key, true);
        } else if (hdr.type == RD_MSG_MONITOR_SELECT) {
            uint8_t idx = 0;
            if ((err = rd_proto_read_monitor_select(buf, hdr.length, &idx)) != RD_OK) {
                rx->err = err;
                break;
            }
            atomic_store(&rx->want_monitor, (int)idx);   /* a sessão valida o índice */
        } else if (hdr.type == RD_MSG_BYE) {
            rx->err = RD_OK;   /* o viewer encerrou normalmente */
            break;
        }
        /* Tipos desconhecidos são ignorados (compatibilidade com versões futuras). */
    }
    atomic_store(&rx->done, true);
    rd_event_set(rx->ack);   /* acorda a sessão se ela estiver esperando um ACK */
    return 0;
}

/* --- Recursos de vídeo, recriados só quando a resolução muda ------------ */
typedef struct rd_video_bufs {
    uint32_t w, h;
    uint8_t *prev;        /* último frame visto (base da detecção de mudanças) */
    rd_rect *tiles;
    uint8_t *msg;         /* mensagem de vídeo montada no lugar (tiles ou H.264) */
    size_t msg_cap;
    /* H.264 (NULL = modo tiles): */
    rd_h264_enc *enc;
    uint8_t *nv12;
    uint32_t enc_w, enc_h;   /* dimensões PARES (exigência do 4:2:0) */
} rd_video_bufs;

static void rd_video_bufs_free(rd_video_bufs *b)
{
    rd_h264_enc_destroy(&b->enc);
    free(b->prev);
    free(b->tiles);
    free(b->msg);
    free(b->nv12);
    memset(b, 0, sizeof *b);   /* zera ponteiros e dimensões juntos */
}

/* Taxa proporcional à área: ~0,15 bit por pixel a 30 fps (1080p ~ 9 Mbit/s).
 * Generosa para LAN: o gargalo de nitidez em tela de computador é o texto. */
static uint32_t rd_bitrate_kbps(uint32_t w, uint32_t h)
{
    uint64_t kbps = (uint64_t)w * h * RD_FPS * 15 / 100 / 1000;
    return (uint32_t)(kbps < 2000 ? 2000 : (kbps > 25000 ? 25000 : kbps));
}

static rd_err rd_video_bufs_resize(rd_video_bufs *b, uint32_t w, uint32_t h, bool want_h264)
{
    rd_video_bufs_free(b);
    b->prev = malloc((size_t)w * h * RD_BYTES_PER_PIXEL);
    b->tiles = malloc(rd_tiles_grid_count(w, h) * sizeof *b->tiles);
    b->msg_cap = rd_proto_frame_max_size(w, h);
    b->msg = malloc(b->msg_cap);
    if (b->prev == NULL || b->tiles == NULL || b->msg == NULL) {
        rd_video_bufs_free(b);
        return RD_ERR_NO_MEMORY;
    }
    b->w = w;
    b->h = h;

    if (want_h264 && w >= 64 && h >= 64) {
        rd_h264_enc_params p = { .width = w & ~1u, .height = h & ~1u, .fps = RD_FPS,
                                 .bitrate_kbps = rd_bitrate_kbps(w, h), .allow_hw = true };
        b->nv12 = malloc(rd_nv12_size(p.width, p.height));
        if (b->nv12 != NULL && rd_h264_enc_create(&p, &b->enc) == RD_OK) {
            b->enc_w = p.width;
            b->enc_h = p.height;
            rd_log_write(RD_LOG_INFO, "host", "video: H.264 %s (%s) %ux%u @ %u kbit/s",
                         rd_h264_enc_name(b->enc), rd_h264_enc_is_hw(b->enc) ? "HW" : "SW",
                         p.width, p.height, p.bitrate_kbps);
        } else {
            /* Sem encoder utilizável: a sessão segue com tiles (nunca fica sem imagem). */
            free(b->nv12);
            b->nv12 = NULL;
            rd_log_write(RD_LOG_WARN, "host", "video: H.264 unavailable, using tiles");
        }
    }
    return RD_OK;
}

/* Detecta o que mudou e atualiza `prev` (no caminho H.264 a imagem inteira é
 * codificada; os tiles só dizem SE vale a pena codificar). */
static size_t rd_track_changes(rd_video_bufs *b, const rd_frame *f, bool full)
{
    size_t n = rd_tiles_diff(full ? NULL : b->prev, f->pixels, f->stride, f->width, f->height,
                             b->tiles, rd_tiles_grid_count(f->width, f->height));
    for (size_t i = 0; i < n; i++) {
        rd_tile_copy(b->prev, (size_t)b->w * RD_BYTES_PER_PIXEL, f->pixels, f->stride, b->tiles[i]);
    }
    return n;
}

/* Monta um VIDEO_FRAME com os tiles alterados e atualiza `prev`. */
static rd_err rd_build_frame(rd_video_bufs *b, const rd_frame *f, bool full, uint32_t frame_id,
                             rd_compressor *comp, size_t *msg_len, size_t *tile_count)
{
    size_t n = rd_tiles_diff(full ? NULL : b->prev, f->pixels, f->stride, f->width, f->height,
                             b->tiles, rd_tiles_grid_count(f->width, f->height));
    *tile_count = n;
    if (n == 0) {
        return RD_OK;
    }

    rd_frame_builder fb;
    rd_err err = rd_proto_frame_begin(&fb, b->msg, b->msg_cap, frame_id);
    uint8_t tmp[RD_TILE_SIZE * RD_TILE_SIZE * RD_BYTES_PER_PIXEL];   /* 16 KiB na stack */

    for (size_t i = 0; i < n && err == RD_OK; i++) {
        rd_rect r = b->tiles[i];
        size_t raw = rd_rect_bytes(r);
        uint8_t *dst = rd_proto_frame_tile_reserve(&fb, r, raw);
        if (dst == NULL) {
            return RD_ERR_FULL;
        }
        rd_tile_pack(f->pixels, f->stride, r, tmp);

        /* Comprimido só vale se ficar MENOR que o raw; senão manda raw. */
        size_t packed = 0;
        if (rd_compress(comp, tmp, raw, dst, raw - 1, &packed) == RD_OK) {
            err = rd_proto_frame_tile_commit(&fb, RD_TILE_XPRESS, packed);
        } else {
            memcpy(dst, tmp, raw);
            err = rd_proto_frame_tile_commit(&fb, RD_TILE_RAW, raw);
        }
        rd_tile_copy(b->prev, (size_t)b->w * RD_BYTES_PER_PIXEL, f->pixels, f->stride, r);
    }
    return err == RD_OK ? rd_proto_frame_end(&fb, msg_len) : err;
}

static bool rd_session_should_stop(rd_host *h, rd_host_rx *rx)
{
    return atomic_load(&h->session_stop) || atomic_load(&h->stopping) || atomic_load(&rx->done);
}

/*
 * Antes do consentimento: handshake TLS e HELLO do viewer. Devolve o ID
 * (comprovado pela chave) para mostrar ao usuário. Daqui só sai o próprio
 * handshake: o nosso HELLO vai depois do "sim".
 */
static rd_err rd_host_greet(rd_tls *t, char peer_id[RD_ID_STR_SIZE], uint64_t *peer_caps,
                            char password[RD_MAX_PASSWORD + 1])
{
    rd_err err = rd_tls_handshake(t, RD_TLS_HANDSHAKE_MS);
    if (err != RD_OK) {
        return err;
    }
    uint8_t fp[RD_FP_SIZE];
    rd_tls_peer_fingerprint(t, fp);
    rd_fp_to_id(fp, peer_id);

    uint8_t buf[64];
    rd_msg_header hdr;
    if ((err = rd_msg_recv(t, &hdr, buf, sizeof buf, RD_HELLO_TIMEOUT_MS)) != RD_OK) {
        return err;
    }
    rd_msg_hello hello;
    if (hdr.type != RD_MSG_HELLO || rd_proto_read_hello(buf, hdr.length, &hello) != RD_OK ||
        hello.role != RD_ROLE_VIEWER) {
        return RD_ERR_PROTOCOL;
    }
    *peer_caps = hello.caps;

    /* O viewer avisou no HELLO que manda senha: ela vem na mensagem seguinte. */
    password[0] = '\0';
    if (hello.caps & RD_CAP_AUTH_PASSWORD) {
        uint8_t abuf[1 + RD_MAX_PASSWORD];
        err = rd_msg_recv(t, &hdr, abuf, sizeof abuf, RD_AUTH_TIMEOUT_MS);
        if (err == RD_OK && (hdr.type != RD_MSG_AUTH ||
                             rd_proto_read_auth(abuf, hdr.length, password, RD_MAX_PASSWORD + 1) != RD_OK)) {
            err = RD_ERR_PROTOCOL;
        }
        memset(abuf, 0, sizeof abuf);   /* cópia da senha na stack */
    }
    return err;
}

/* Decide o que fazer com a senha recebida, aplicando o bloqueio por tentativas. */
static rd_auth_status rd_host_check_password(rd_host *h, const char *password)
{
    uint64_t now = rd_time_ms();
    if (now < h->auth_locked_until) {
        return RD_AUTH_LOCKED;   /* nem calcula o hash: sem custo de CPU durante o bloqueio */
    }
    rd_auth_status st = h->cb.auth ? h->cb.auth(h->cb.user, password) : RD_AUTH_DISABLED;
    if (st == RD_AUTH_OK) {
        h->auth_failures = 0;
        h->auth_lock_ms = 0;
    } else if (st == RD_AUTH_WRONG && ++h->auth_failures >= RD_AUTH_MAX_FAILURES) {
        h->auth_failures = 0;
        h->auth_lock_ms = h->auth_lock_ms == 0 ? RD_AUTH_LOCK_MS
                        : (h->auth_lock_ms * 2 > RD_AUTH_LOCK_MAX_MS ? RD_AUTH_LOCK_MAX_MS
                                                                       : h->auth_lock_ms * 2);
        h->auth_locked_until = now + h->auth_lock_ms;
        rd_log_write(RD_LOG_WARN, "host", "too many wrong passwords: locked for %u s",
                     (unsigned)(h->auth_lock_ms / 1000));
    }
    return st;
}

/* Lista de telas no formato do protocolo (current = índice transmitido). */
static void rd_fill_monitors(rd_msg_monitors *m, const rd_monitor_info *mons, size_t n, size_t current)
{
    memset(m, 0, sizeof *m);
    m->count = (uint8_t)n;
    m->current = (uint8_t)current;
    memcpy(m->mon, mons, n * sizeof *mons);
}

static rd_err rd_send_monitors(rd_tls *t, const rd_monitor_info *mons, size_t n, size_t current)
{
    rd_msg_monitors m;
    rd_fill_monitors(&m, mons, n, current);
    uint8_t buf[2 + RD_PROTO_HEADER_SIZE + RD_MAX_MONITORS * 13];
    size_t len = 0;
    rd_err err = rd_proto_write_monitors(&m, buf, sizeof buf, &len);
    return err == RD_OK ? rd_tls_send_all(t, buf, len) : err;
}

/* Envia uma mensagem de vídeo e espera o ACK (controle de fluxo): só
 * capturamos o próximo frame depois que o viewer confirmou este. Sem isso,
 * numa rede lenta os frames se acumulariam nos buffers e o viewer veria a
 * tela com segundos de atraso. */
static rd_err rd_send_video(rd_host *h, rd_host_rx *rx, rd_tls *t, const uint8_t *msg, size_t len)
{
    rd_err err = rd_tls_send_all(t, msg, len);
    while (err == RD_OK && !rd_session_should_stop(h, rx) && rd_event_wait(rx->ack, 100) != RD_OK) {
    }
    return err;
}

/* Um passo do caminho H.264: codifica se mudou algo (ou se está "assentando"). */
static rd_err rd_h264_step(rd_host *h, rd_host_rx *rx, rd_tls *t, rd_video_bufs *vb,
                           const rd_frame *f, bool full, int *settle, uint32_t *frame_id)
{
    size_t changed = rd_track_changes(vb, f, full);
    if (changed > 0) {
        *settle = RD_SETTLE_FRAMES;
    }
    bool key = atomic_exchange(&rx->want_key, false) || full;
    if (changed == 0 && *settle == 0 && !key) {
        return RD_OK;   /* tela parada e já nítida: nada a enviar */
    }
    if (changed == 0 && *settle > 0) {
        (*settle)--;
    }

    rd_bgra_to_nv12(f->pixels, f->stride, vb->enc_w, vb->enc_h, vb->nv12);
    size_t len = 0;
    bool is_key = false;
    rd_err err = rd_h264_enc_encode(vb->enc, vb->nv12, key, vb->msg + RD_PROTO_H264_PREFIX,
                                    vb->msg_cap - RD_PROTO_H264_PREFIX, &len, &is_key);
    if (err == RD_ERR_FULL) {
        atomic_store(&rx->want_key, true);   /* frame gigante descartado: recomeça num keyframe */
        return RD_OK;
    }
    if (err != RD_OK || len == 0) {
        return err;
    }
    if ((err = rd_proto_h264_prefix(vb->msg, vb->msg_cap, *frame_id, is_key, len)) != RD_OK) {
        return err;
    }
    (*frame_id)++;
    return rd_send_video(h, rx, t, vb->msg, RD_PROTO_H264_PREFIX + len);
}

static rd_err rd_host_session(rd_host *h, rd_tls *t, uint64_t peer_caps)
{
    uint8_t hello[64];
    size_t hello_len = 0;
    rd_proto_write_hello(&(rd_msg_hello){ RD_PROTO_VERSION, RD_ROLE_HOST, RD_HOST_CAPS },
                         hello, sizeof hello, &hello_len);
    rd_err err = rd_tls_send_all(t, hello, hello_len);   /* "aceito": libera o viewer */
    if (err != RD_OK) {
        return err;
    }

    rd_capture *cap = NULL;
    rd_compressor *comp = NULL;
    rd_host_rx rx = { .tls = t };   /* vive na stack: a thread rx é encerrada antes do return */
    rd_thread *rx_thread = NULL;
    rd_video_bufs vb = { 0 };
    atomic_init(&rx.done, false);
    atomic_init(&rx.want_key, false);
    atomic_init(&rx.want_monitor, -1);
    /* H.264 só se o viewer anunciou que decodifica; senão tiles (viewer M2). */
    const bool want_h264 = (peer_caps & RD_CAP_VIDEO_H264) != 0;
    const bool multi = (peer_caps & RD_CAP_MULTI_MONITOR) != 0;
    rd_monitor_info mons[RD_MAX_MONITORS];
    size_t nmon = 0, cur = 0;   /* a captura começa na principal = índice 0 */

    if ((err = rd_capture_list_monitors(mons, RD_MAX_MONITORS, &nmon)) != RD_OK ||
        (err = rd_mutex_create(&rx.mon_lock)) != RD_OK ||
        (err = rd_capture_create(&cap)) != RD_OK ||
        (err = rd_compressor_create(&comp)) != RD_OK ||
        (err = rd_event_create(&rx.ack)) != RD_OK) {
        goto cleanup;
    }
    rx.mon = mons[0];   /* antes da thread rx existir: sem lock */
    if ((err = rd_thread_create(rd_host_rx_thread, &rx, &rx_thread)) != RD_OK ||
        (multi && (err = rd_send_monitors(t, mons, nmon, cur)) != RD_OK)) {
        goto cleanup;
    }

    uint32_t frame_id = 0;
    int settle = 0;
    bool full = true;
    const char *backend = NULL;
    uint64_t next_scan = rd_time_ms() + RD_MONITOR_POLL_MS;
    while (!rd_session_should_stop(h, &rx)) {
        uint64_t t0 = rd_time_ms();

        /* --- Telas: pedido de troca do viewer ou monitor (des)plugado --- */
        int want = atomic_exchange(&rx.want_monitor, -1);
        bool list_changed = false;
        if (t0 >= next_scan) {
            rd_monitor_info now[RD_MAX_MONITORS];
            size_t n = 0;
            if (rd_capture_list_monitors(now, RD_MAX_MONITORS, &n) == RD_OK &&
                (n != nmon || memcmp(now, mons, n * sizeof *now) != 0)) {
                memcpy(mons, now, n * sizeof *now);
                nmon = n;
                list_changed = true;
                if (cur >= nmon) {
                    want = 0;   /* a tela que víamos sumiu: volta para a principal */
                }
            }
            next_scan = t0 + RD_MONITOR_POLL_MS;
        }
        if (want >= 0 && (size_t)want < nmon && ((size_t)want != cur || list_changed)) {
            cur = (size_t)want;
            rd_capture_select(cap, &mons[cur]);
            rd_rx_set_monitor(&rx, &mons[cur]);
            full = true;   /* imagem nova inteira (keyframe), mesmo se o tamanho for igual */
            list_changed = true;
            rd_log_write(RD_LOG_INFO, "host", "monitor %zu: %ux%u at (%d,%d)", cur + 1,
                         mons[cur].w, mons[cur].h, mons[cur].x, mons[cur].y);
        }
        if (list_changed && multi && (err = rd_send_monitors(t, mons, nmon, cur)) != RD_OK) {
            break;
        }

        rd_frame f;
        if (rd_capture_frame(cap, &f) != RD_OK) {
            rd_sleep_ms(100);   /* ex.: tela do UAC/bloqueio: tenta de novo */
            continue;
        }
        if (backend != rd_capture_backend(cap)) {   /* texto estático: comparar ponteiro basta */
            backend = rd_capture_backend(cap);
            rd_log_write(RD_LOG_INFO, "host", "capture: %s", backend);
        }

        if (f.width != vb.w || f.height != vb.h) {
            if ((err = rd_video_bufs_resize(&vb, f.width, f.height, want_h264)) != RD_OK) {
                break;
            }
            /* Em H.264 a imagem tem dimensões pares (corta no máx. 1 pixel). */
            uint32_t sw = vb.enc ? vb.enc_w : f.width, sh = vb.enc ? vb.enc_h : f.height;
            uint8_t msg[16];
            size_t len = 0;
            rd_proto_write_screen(&(rd_msg_screen){ (uint16_t)sw, (uint16_t)sh }, msg, sizeof msg, &len);
            if ((err = rd_tls_send_all(t, msg, len)) != RD_OK) {
                break;
            }
            full = true;   /* resolução nova: tela inteira / keyframe */
        }

        if (vb.enc != NULL) {
            err = rd_h264_step(h, &rx, t, &vb, &f, full, &settle, &frame_id);
        } else {
            size_t msg_len = 0, tiles = 0;
            err = rd_build_frame(&vb, &f, full, frame_id, comp, &msg_len, &tiles);
            if (err == RD_OK && tiles > 0) {
                frame_id++;
                err = rd_send_video(h, &rx, t, vb.msg, msg_len);
            }
        }
        full = false;
        if (err != RD_OK) {
            break;
        }

        uint64_t elapsed = rd_time_ms() - t0;
        if (elapsed < RD_FRAME_INTERVAL_MS) {
            rd_sleep_ms((uint32_t)(RD_FRAME_INTERVAL_MS - elapsed));
        }
    }

    if (atomic_load(&h->session_stop) || atomic_load(&h->stopping)) {
        uint8_t bye[RD_PROTO_HEADER_SIZE];
        size_t len = 0;
        rd_proto_write_bye(bye, sizeof bye, &len);
        rd_tls_send_all(t, bye, len);   /* melhor esforço: avisa o viewer */
    }

cleanup:
    rd_tls_shutdown(t);   /* destrava o recv da thread rx */
    if (rx_thread != NULL) {
        rd_thread_join(&rx_thread, NULL);
        /* O motivo do fim veio do viewer. Se ele mandou BYE (rx.err == OK), o
         * fim é normal mesmo que um envio nosso tenha falhado logo depois. */
        if (err == RD_OK || rx.err == RD_OK) {
            err = rx.err;
        }
    }
    rd_video_bufs_free(&vb);
    rd_event_destroy(&rx.ack);
    rd_compressor_destroy(&comp);
    rd_capture_destroy(&cap);
    rd_mutex_destroy(&rx.mon_lock);
    return err;
}

/* Publica (ou retira, com NULL) a conexão atual para rd_host_end_session().
 * Devolve true se o host já está parando: aí quem chamou encerra sozinho. */
static bool rd_host_publish(rd_host *h, rd_tls *t)
{
    rd_mutex_lock(h->lock);
    h->session_tls = t;
    bool stopping = atomic_load(&h->stopping);
    rd_mutex_unlock(h->lock);
    return stopping;
}

/* Uma conexão do começo ao fim: autentica, pede consentimento, roda a sessão. */
static void rd_host_handle(rd_host *h, rd_socket *s, const char *peer)
{
    rd_tls *t = NULL;
    if (rd_tls_create(&s, h->id, RD_TLS_SERVER, &t) != RD_OK) {   /* s vira posse do TLS */
        return;
    }
    atomic_store(&h->session_stop, false);
    /* Publica ANTES do handshake: assim o stop consegue cancelar um handshake lento. */
    if (rd_host_publish(h, t)) {
        rd_host_publish(h, NULL);
        rd_tls_close(&t);
        return;
    }

    char peer_id[RD_ID_STR_SIZE] = "";
    char password[RD_MAX_PASSWORD + 1];
    uint64_t peer_caps = 0;
    rd_err err = rd_host_greet(t, peer_id, &peer_caps, password);
    if (err != RD_OK) {
        /* Sem evento para a UI: pode ser só um scanner de portas ou um RDesk antigo. */
        rd_log_write(RD_LOG_INFO, "host", "handshake with %s failed: %s", peer, rd_err_str(err));
        memset(password, 0, sizeof password);
        rd_host_publish(h, NULL);
        rd_tls_close(&t);
        return;
    }
    rd_log_write(RD_LOG_INFO, "host", "connection request from %s (ID %s)", peer, peer_id);

    /* --- Acesso não supervisionado: senha certa dispensa o pedido de aceite.
     * O indicador vermelho de sessão continua aparecendo de qualquer forma. */
    bool unattended = false;
    if (peer_caps & RD_CAP_AUTH_PASSWORD) {
        rd_auth_status st = rd_host_check_password(h, password);
        uint8_t res[RD_PROTO_HEADER_SIZE + 1];
        size_t res_len = 0;
        rd_proto_write_auth_result(st, res, sizeof res, &res_len);
        err = rd_tls_send_all(t, res, res_len);
        if (st == RD_AUTH_WRONG || st == RD_AUTH_LOCKED) {
            rd_log_write(RD_LOG_WARN, "host", "%s password from %s",
                         st == RD_AUTH_WRONG ? "wrong" : "locked-out", peer);
            h->cb.event(h->cb.user, RD_HOST_AUTH_FAILED, peer, peer_id,
                        st == RD_AUTH_WRONG ? RD_ERR_AUTH : RD_ERR_LOCKED);
            err = RD_ERR_AUTH;   /* encerra a conexão abaixo */
        }
        unattended = st == RD_AUTH_OK;
    }
    memset(password, 0, sizeof password);   /* a senha não fica na memória */

    if (err == RD_OK) {
        if (!unattended && (!h->cb.consent(h->cb.user, peer, peer_id) || atomic_load(&h->stopping))) {
            h->cb.event(h->cb.user, RD_HOST_REJECTED, peer, peer_id, RD_ERR_DENIED);
        } else {
            h->cb.event(h->cb.user, unattended ? RD_HOST_SESSION_STARTED_UNATTENDED
                                               : RD_HOST_SESSION_STARTED, peer, peer_id, RD_OK);
            err = rd_host_session(h, t, peer_caps);
            rd_log_write(RD_LOG_INFO, "host", "session with %s ended: %s", peer, rd_err_str(err));
            h->cb.event(h->cb.user, RD_HOST_SESSION_ENDED, peer, peer_id, err);
        }
    }
    rd_host_publish(h, NULL);   /* retira antes de liberar: end_session nunca vê lixo */
    rd_tls_close(&t);
}

/* Retira o cano que o agente do servidor deixou na caixa de entrada (ou NULL). */
static rd_socket *rd_host_take_pending(rd_host *h, char peer[RD_NET_ADDR_MAX])
{
    rd_mutex_lock(h->pend_lock);
    rd_socket *s = h->pend_sock;
    bool stale = s != NULL && rd_time_ms() - h->pend_time > RD_PENDING_MAX_AGE_MS;
    h->pend_sock = NULL;
    memcpy(peer, h->pend_peer, RD_NET_ADDR_MAX);
    rd_mutex_unlock(h->pend_lock);
    if (stale) {
        rd_net_close(&s);   /* fechar fora do lock */
    }
    return s;
}

static void rd_host_serve(rd_host *h, rd_socket *s, const char *peer)
{
    atomic_store(&h->busy, true);
    rd_host_handle(h, s, peer);
    atomic_store(&h->busy, false);
}

static int rd_host_thread(void *arg)
{
    rd_host *h = arg;
    while (!atomic_load(&h->stopping)) {
        rd_socket *s = NULL;
        char peer[RD_NET_ADDR_MAX];
        rd_err err = RD_ERR_TIMEOUT;
        if (h->listener != NULL) {
            err = rd_net_accept(h->listener, RD_ACCEPT_POLL_MS, &s, peer);
        } else {
            rd_sleep_ms(RD_ACCEPT_POLL_MS);   /* sem rede local: só o servidor entrega conexões */
        }
        if (err == RD_OK) {
            rd_host_serve(h, s, peer);   /* rede local */
        } else if (err != RD_ERR_TIMEOUT) {
            rd_sleep_ms(100);
        }
        if ((s = rd_host_take_pending(h, peer)) != NULL) {
            rd_host_serve(h, s, peer);   /* via servidor: daqui em diante é igual */
        }
    }
    rd_socket *left = rd_host_take_pending(h, (char[RD_NET_ADDR_MAX]){ 0 });
    rd_net_close(&left);
    return 0;
}

/* --- Callbacks do agente do servidor (rodam na thread do agente) ---------- */

static void rd_host_on_relay_incoming(void *user, rd_socket **s, const char *peer)
{
    rd_host *h = user;
    if (atomic_load(&h->busy) || atomic_load(&h->stopping)) {
        return;   /* uma sessão por vez: o agente fecha o cano e o viewer recebe erro */
    }
    rd_mutex_lock(h->pend_lock);
    if (h->pend_sock == NULL) {
        h->pend_sock = *s;
        *s = NULL;
        h->pend_time = rd_time_ms();
        /* O usuário vê no pedido de acesso que a conexão veio pela internet. */
        snprintf(h->pend_peer, sizeof h->pend_peer, "%s (via servidor)", peer);
    }
    rd_mutex_unlock(h->pend_lock);
}

static void rd_host_on_relay_status(void *user, rd_err st)
{
    rd_host *h = user;
    h->cb.event(h->cb.user, RD_HOST_RELAY_STATUS, h->relay_server, "", st);
}

rd_err rd_host_set_relay(rd_host *h, const char *server, uint16_t port)
{
    if (h == NULL) {
        return RD_ERR_INVALID_ARG;
    }
    rd_relay_agent_stop(&h->agent);
    if (server == NULL || server[0] == '\0') {
        return RD_OK;
    }
    if (strlen(server) >= sizeof h->relay_server) {
        return RD_ERR_INVALID_ARG;
    }
    memcpy(h->relay_server, server, strlen(server) + 1);   /* antes de o agente existir */
    rd_relay_agent_callbacks cb = { .incoming = rd_host_on_relay_incoming,
                                    .status = rd_host_on_relay_status, .user = h };
    return rd_relay_agent_start(server, port, h->id, &cb, &h->agent);
}

rd_err rd_host_start(uint16_t port, const rd_identity *id, const rd_host_callbacks *cb,
                     rd_host **out)
{
    if (id == NULL || cb == NULL || cb->consent == NULL || cb->event == NULL || out == NULL) {
        return RD_ERR_INVALID_ARG;
    }
    *out = NULL;
    rd_host *h = calloc(1, sizeof *h);
    if (h == NULL) {
        return RD_ERR_NO_MEMORY;
    }
    h->id = id;
    h->cb = *cb;
    atomic_init(&h->stopping, false);
    atomic_init(&h->session_stop, false);
    atomic_init(&h->busy, false);

    rd_err err = rd_mutex_create(&h->lock);
    if (err == RD_OK) {
        err = rd_mutex_create(&h->pend_lock);
    }
    if (err == RD_OK && port != 0) {
        err = rd_net_listen(port, &h->listener);
    }
    if (err == RD_OK) {
        err = rd_thread_create(rd_host_thread, h, &h->thread);
    }
    if (err != RD_OK) {
        rd_net_close(&h->listener);
        rd_mutex_destroy(&h->pend_lock);
        rd_mutex_destroy(&h->lock);
        free(h);
        return err;
    }
    *out = h;
    return RD_OK;
}

void rd_host_end_session(rd_host *h)
{
    if (h == NULL) {
        return;
    }
    atomic_store(&h->session_stop, true);
    /* Lock curto só para ler o ponteiro com segurança. rd_tls_shutdown não
     * bloqueia nem pega o lock interno do TLS: nada de locks aninhados. */
    rd_mutex_lock(h->lock);
    if (h->session_tls != NULL) {
        rd_tls_shutdown(h->session_tls);
    }
    rd_mutex_unlock(h->lock);
}

void rd_host_stop(rd_host **host)
{
    if (host == NULL || *host == NULL) {
        return;
    }
    rd_host *h = *host;
    atomic_store(&h->stopping, true);
    rd_host_end_session(h);
    /* Agente primeiro: depois do stop dele, ninguém mais põe nada na caixa de entrada. */
    rd_relay_agent_stop(&h->agent);
    rd_thread_join(&h->thread, NULL);   /* o accept tem timeout: volta logo */
    rd_net_close(&h->listener);
    rd_mutex_destroy(&h->pend_lock);
    rd_mutex_destroy(&h->lock);
    free(h);
    *host = NULL;
}
