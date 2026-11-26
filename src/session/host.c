#include "rd/session/host.h"

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

#include "msg_io.h"
#include "rd/base/log.h"
#include "rd/codec/tiles.h"
#include "rd/platform/capture.h"
#include "rd/platform/compress.h"
#include "rd/platform/input.h"
#include "rd/platform/net.h"
#include "rd/platform/thread.h"
#include "rd/proto/proto.h"

#define RD_HOST_CAPS (RD_CAP_VIDEO_TILES | RD_CAP_INPUT_MOUSE | RD_CAP_INPUT_KEY)

enum {
    RD_FRAME_INTERVAL_MS = 33,      /* ~30 fps */
    RD_HANDSHAKE_TIMEOUT_MS = 10000,
    RD_ACCEPT_POLL_MS = 250
};

struct rd_host {
    rd_socket *listener;
    rd_thread *thread;
    rd_host_callbacks cb;
    atomic_bool stopping;        /* pedido para encerrar o host inteiro */
    atomic_bool session_stop;    /* pedido para encerrar só a sessão atual */
    rd_mutex *lock;              /* protege session_sock */
    rd_socket *session_sock;     /* referência emprestada, só para shutdown */
};

/* --- Thread de recepção da sessão ---------------------------------------
 * Recebe input e ACKs enquanto a thread da sessão captura e envia vídeo.
 * O socket aceita exatamente um remetente + um receptor simultâneos, que é
 * o caso aqui (esta thread nunca envia). */
typedef struct rd_host_rx {
    rd_socket *sock;
    rd_event *ack;
    _Atomic uint32_t screen_w;   /* atualizados pela sessão ao mudar resolução */
    _Atomic uint32_t screen_h;
    atomic_bool done;
    rd_err err;                  /* escrito só por esta thread; lido após o join */
} rd_host_rx;

static int rd_host_rx_thread(void *arg)
{
    rd_host_rx *rx = arg;
    uint8_t buf[64];   /* input é minúsculo: qualquer coisa maior é ataque/bug */
    rd_msg_header hdr;

    for (;;) {
        rd_err err = rd_msg_recv(rx->sock, &hdr, buf, sizeof buf);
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
    uint8_t *prev;        /* último frame enviado (base do diff) */
    rd_rect *tiles;
    uint8_t *msg;         /* mensagem VIDEO_FRAME montada no lugar */
    size_t msg_cap;
} rd_video_bufs;

static void rd_video_bufs_free(rd_video_bufs *b)
{
    free(b->prev);
    free(b->tiles);
    free(b->msg);
    memset(b, 0, sizeof *b);   /* zera ponteiros e dimensões juntos */
}

static rd_err rd_video_bufs_resize(rd_video_bufs *b, uint32_t w, uint32_t h)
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
    return RD_OK;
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

/* Handshake: recebe o HELLO do viewer e responde com o nosso. */
static rd_err rd_host_handshake(rd_socket *s)
{
    uint8_t buf[64];
    rd_msg_header hdr;
    rd_net_set_recv_timeout(s, RD_HANDSHAKE_TIMEOUT_MS);
    rd_err err = rd_msg_recv(s, &hdr, buf, sizeof buf);
    if (err != RD_OK) {
        return err;
    }
    rd_msg_hello hello;
    if (hdr.type != RD_MSG_HELLO || rd_proto_read_hello(buf, hdr.length, &hello) != RD_OK ||
        hello.role != RD_ROLE_VIEWER) {
        return RD_ERR_PROTOCOL;
    }
    rd_net_set_recv_timeout(s, 0);

    size_t len = 0;
    rd_proto_write_hello(&(rd_msg_hello){ RD_PROTO_VERSION, RD_ROLE_HOST, RD_HOST_CAPS },
                         buf, sizeof buf, &len);
    return rd_net_send_all(s, buf, len);
}

static rd_err rd_host_session(rd_host *h, rd_socket *s)
{
    rd_err err = rd_host_handshake(s);
    if (err != RD_OK) {
        return err;
    }

    rd_capture *cap = NULL;
    rd_compressor *comp = NULL;
    rd_host_rx rx = { .sock = s };   /* vive na stack: a thread rx é encerrada antes do return */
    rd_thread *rx_thread = NULL;
    rd_video_bufs vb = { 0 };
    atomic_init(&rx.done, false);

    if ((err = rd_capture_create(&cap)) != RD_OK ||
        (err = rd_compressor_create(&comp)) != RD_OK ||
        (err = rd_event_create(&rx.ack)) != RD_OK ||
        (err = rd_thread_create(rd_host_rx_thread, &rx, &rx_thread)) != RD_OK) {
        goto cleanup;
    }

    uint32_t frame_id = 0;
    bool full = true;
    while (!rd_session_should_stop(h, &rx)) {
        uint64_t t0 = rd_time_ms();
        rd_frame f;
        if (rd_capture_frame(cap, &f) != RD_OK) {
            rd_sleep_ms(100);   /* ex.: tela do UAC/bloqueio: tenta de novo */
            continue;
        }

        if (f.width != vb.w || f.height != vb.h) {
            if ((err = rd_video_bufs_resize(&vb, f.width, f.height)) != RD_OK) {
                break;
            }
            atomic_store(&rx.screen_w, f.width);
            atomic_store(&rx.screen_h, f.height);
            uint8_t msg[16];
            size_t len = 0;
            rd_proto_write_screen(&(rd_msg_screen){ (uint16_t)f.width, (uint16_t)f.height },
                                  msg, sizeof msg, &len);
            if ((err = rd_net_send_all(s, msg, len)) != RD_OK) {
                break;
            }
            full = true;   /* resolução nova: manda a tela inteira */
        }

        size_t msg_len = 0, tiles = 0;
        if ((err = rd_build_frame(&vb, &f, full, frame_id, comp, &msg_len, &tiles)) != RD_OK) {
            break;
        }
        full = false;

        if (tiles > 0) {
            if ((err = rd_net_send_all(s, vb.msg, msg_len)) != RD_OK) {
                break;
            }
            frame_id++;
            /* Controle de fluxo: só captura o próximo frame depois do ACK.
             * Sem isso, numa rede lenta os frames se acumulariam nos buffers
             * e o viewer veria a tela com segundos de atraso. */
            while (!rd_session_should_stop(h, &rx) && rd_event_wait(rx.ack, 100) != RD_OK) {
            }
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
        rd_net_send_all(s, bye, len);   /* melhor esforço: avisa o viewer */
    }

cleanup:
    rd_net_shutdown(s);   /* destrava o recv da thread rx */
    if (rx_thread != NULL) {
        rd_thread_join(&rx_thread, NULL);
        if (err == RD_OK) {
            err = rx.err;   /* o motivo do fim veio do lado do viewer */
        }
    }
    rd_video_bufs_free(&vb);
    rd_event_destroy(&rx.ack);
    rd_compressor_destroy(&comp);
    rd_capture_destroy(&cap);
    return err;
}

/* --- Thread do host: aceita, pede consentimento, roda a sessão ---------- */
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

        rd_log_write(RD_LOG_INFO, "host", "connection request from %s", peer);
        /* Nenhum byte do protocolo é lido antes do "sim" do usuário local. */
        if (!h->cb.consent(h->cb.user, peer) || atomic_load(&h->stopping)) {
            rd_net_close(&s);
            h->cb.event(h->cb.user, RD_HOST_REJECTED, peer, RD_ERR_DENIED);
            continue;
        }

        atomic_store(&h->session_stop, false);
        rd_mutex_lock(h->lock);
        h->session_sock = s;
        rd_mutex_unlock(h->lock);

        h->cb.event(h->cb.user, RD_HOST_SESSION_STARTED, peer, RD_OK);
        err = rd_host_session(h, s);

        rd_mutex_lock(h->lock);
        h->session_sock = NULL;
        rd_mutex_unlock(h->lock);
        rd_net_close(&s);

        rd_log_write(RD_LOG_INFO, "host", "session with %s ended: %s", peer, rd_err_str(err));
        h->cb.event(h->cb.user, RD_HOST_SESSION_ENDED, peer, err);
    }
    return 0;
}

rd_err rd_host_start(uint16_t port, const rd_host_callbacks *cb, rd_host **out)
{
    if (cb == NULL || cb->consent == NULL || cb->event == NULL || out == NULL) {
        return RD_ERR_INVALID_ARG;
    }
    *out = NULL;
    rd_host *h = calloc(1, sizeof *h);
    if (h == NULL) {
        return RD_ERR_NO_MEMORY;
    }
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
    /* Lock curto só para ler o ponteiro com segurança; shutdown não bloqueia. */
    rd_mutex_lock(h->lock);
    if (h->session_sock != NULL) {
        rd_net_shutdown(h->session_sock);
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
