#include "rd/session/host.h"

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

#include "msg_io.h"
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

#define RD_HOST_CAPS (RD_CAP_VIDEO_TILES | RD_CAP_VIDEO_H264 | RD_CAP_INPUT_MOUSE | RD_CAP_INPUT_KEY)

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
    RD_ACCEPT_POLL_MS = 250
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
};

/* --- Thread de recepção da sessão ---------------------------------------
 * Recebe input e ACKs enquanto a thread da sessão captura e envia vídeo.
 * A conexão TLS aceita um receptor + remetentes simultâneos (crypto/tls.h). */
typedef struct rd_host_rx {
    rd_tls *tls;
    rd_event *ack;
    _Atomic uint32_t screen_w;   /* atualizados pela sessão ao mudar resolução */
    _Atomic uint32_t screen_h;
    atomic_bool want_key;        /* o viewer pediu keyframe (decoder perdeu o fio) */
    atomic_bool done;
    rd_err err;                  /* escrito só por esta thread; lido após o join */
} rd_host_rx;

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
            rd_input_mouse(&m, atomic_load(&rx->screen_w), atomic_load(&rx->screen_h));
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
static rd_err rd_host_greet(rd_tls *t, char peer_id[RD_ID_STR_SIZE], uint64_t *peer_caps)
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
    return RD_OK;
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
    /* H.264 só se o viewer anunciou que decodifica; senão tiles (viewer M2). */
    const bool want_h264 = (peer_caps & RD_CAP_VIDEO_H264) != 0;

    if ((err = rd_capture_create(&cap)) != RD_OK ||
        (err = rd_compressor_create(&comp)) != RD_OK ||
        (err = rd_event_create(&rx.ack)) != RD_OK ||
        (err = rd_thread_create(rd_host_rx_thread, &rx, &rx_thread)) != RD_OK) {
        goto cleanup;
    }

    uint32_t frame_id = 0;
    int settle = 0;
    bool full = true;
    const char *backend = NULL;
    while (!rd_session_should_stop(h, &rx)) {
        uint64_t t0 = rd_time_ms();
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
            atomic_store(&rx.screen_w, sw);
            atomic_store(&rx.screen_h, sh);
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
    uint64_t peer_caps = 0;
    rd_err err = rd_host_greet(t, peer_id, &peer_caps);
    if (err != RD_OK) {
        /* Sem evento para a UI: pode ser só um scanner de portas ou um RDesk antigo. */
        rd_log_write(RD_LOG_INFO, "host", "handshake with %s failed: %s", peer, rd_err_str(err));
    } else {
        rd_log_write(RD_LOG_INFO, "host", "connection request from %s (ID %s)", peer, peer_id);
        if (!h->cb.consent(h->cb.user, peer, peer_id) || atomic_load(&h->stopping)) {
            h->cb.event(h->cb.user, RD_HOST_REJECTED, peer, peer_id, RD_ERR_DENIED);
        } else {
            h->cb.event(h->cb.user, RD_HOST_SESSION_STARTED, peer, peer_id, RD_OK);
            err = rd_host_session(h, t, peer_caps);
            rd_log_write(RD_LOG_INFO, "host", "session with %s ended: %s", peer, rd_err_str(err));
            h->cb.event(h->cb.user, RD_HOST_SESSION_ENDED, peer, peer_id, err);
        }
    }
    rd_host_publish(h, NULL);   /* retira antes de liberar: end_session nunca vê lixo */
    rd_tls_close(&t);
}

static int rd_host_thread(void *arg)
{
    rd_host *h = arg;
    while (!atomic_load(&h->stopping)) {
        rd_socket *s = NULL;
        char peer[RD_NET_ADDR_MAX];
        rd_err err = rd_net_accept(h->listener, RD_ACCEPT_POLL_MS, &s, peer);
        if (err == RD_ERR_TIMEOUT) {
            continue;
        }
        if (err != RD_OK) {
            rd_sleep_ms(100);
            continue;
        }
        rd_host_handle(h, s, peer);
    }
    return 0;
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

    rd_err err = rd_mutex_create(&h->lock);
    if (err == RD_OK) {
        err = rd_net_listen(port, &h->listener);
    }
    if (err == RD_OK) {
        err = rd_thread_create(rd_host_thread, h, &h->thread);
    }
    if (err != RD_OK) {
        rd_net_close(&h->listener);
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
    rd_thread_join(&h->thread, NULL);   /* o accept tem timeout: volta logo */
    rd_net_close(&h->listener);
    rd_mutex_destroy(&h->lock);
    free(h);
    *host = NULL;
}
