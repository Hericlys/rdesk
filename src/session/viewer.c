#include "rd/session/viewer.h"

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

#include "msg_io.h"
#include "rd/codec/tiles.h"
#include "rd/platform/compress.h"
#include "rd/platform/net.h"
#include "rd/platform/thread.h"

#define RD_VIEWER_CAPS (RD_CAP_VIDEO_TILES | RD_CAP_INPUT_MOUSE | RD_CAP_INPUT_KEY)

enum {
    RD_CONNECT_TIMEOUT_MS = 5000,
    /* O host só responde depois que o usuário dele clicar em "Sim". */
    RD_CONSENT_TIMEOUT_MS = 60000,
    RD_HOST_MAX = 256
};

struct rd_viewer {
    char host[RD_HOST_MAX];
    uint16_t port;
    rd_viewer_callbacks cb;
    rd_thread *thread;
    atomic_bool stopping;

    /* send_lock: serializa envios (UI manda input, a thread de rede manda ACK)
     * e protege o ponteiro `sock`, que nasce na thread de rede. */
    rd_mutex *send_lock;
    rd_socket *sock;

    /* fb_lock: protege o framebuffer, escrito pela rede e lido pela UI. */
    rd_mutex *fb_lock;
    uint8_t *fb;
    uint32_t fb_w, fb_h;
};

static rd_err rd_viewer_send(rd_viewer *v, const uint8_t *buf, size_t len)
{
    rd_err err = RD_ERR_CLOSED;
    rd_mutex_lock(v->send_lock);   /* seção crítica = um send de poucos bytes */
    if (v->sock != NULL) {
        err = rd_net_send_all(v->sock, buf, len);
    }
    rd_mutex_unlock(v->send_lock);
    return err;
}

static rd_err rd_viewer_handshake(rd_viewer *v, rd_socket *s)
{
    uint8_t buf[64];
    size_t len = 0;
    rd_proto_write_hello(&(rd_msg_hello){ RD_PROTO_VERSION, RD_ROLE_VIEWER, RD_VIEWER_CAPS },
                         buf, sizeof buf, &len);
    rd_err err = rd_viewer_send(v, buf, len);
    if (err != RD_OK) {
        return err;
    }

    rd_net_set_recv_timeout(s, RD_CONSENT_TIMEOUT_MS);
    rd_msg_header hdr;
    err = rd_msg_recv(s, &hdr, buf, sizeof buf);
    if (err != RD_OK) {
        /* O host fecha a conexão sem responder quando o usuário recusa. */
        return err == RD_ERR_CLOSED ? RD_ERR_DENIED : err;
    }
    rd_msg_hello hello;
    if (hdr.type != RD_MSG_HELLO || rd_proto_read_hello(buf, hdr.length, &hello) != RD_OK ||
        hello.role != RD_ROLE_HOST) {
        return RD_ERR_PROTOCOL;
    }
    rd_net_set_recv_timeout(s, 0);
    return RD_OK;
}

static rd_err rd_viewer_on_screen(rd_viewer *v, const uint8_t *p, size_t len)
{
    rd_msg_screen m;
    rd_err err = rd_proto_read_screen(p, len, &m);
    if (err != RD_OK) {
        return err;
    }
    /* Aloca FORA do lock e só troca o ponteiro dentro dele: a UI nunca espera um calloc. */
    uint8_t *fresh = calloc((size_t)m.width * m.height, RD_BYTES_PER_PIXEL);
    if (fresh == NULL) {
        return RD_ERR_NO_MEMORY;
    }
    rd_mutex_lock(v->fb_lock);
    uint8_t *old = v->fb;
    v->fb = fresh;
    v->fb_w = m.width;
    v->fb_h = m.height;
    rd_mutex_unlock(v->fb_lock);
    free(old);

    v->cb.event(v->cb.user, RD_VIEWER_RESIZED, RD_OK);
    return RD_OK;
}

static rd_err rd_viewer_on_frame(rd_viewer *v, rd_compressor *comp, const uint8_t *p, size_t len)
{
    rd_reader r = rd_reader_init(p, len);
    uint32_t frame_id = 0;
    uint16_t count = 0;
    rd_err err = rd_proto_frame_read_begin(&r, &frame_id, &count);
    /* fb_w/fb_h só são escritos por esta thread: ler sem lock aqui é seguro. */
    if (err != RD_OK || v->fb == NULL) {
        return RD_ERR_PROTOCOL;
    }

    uint8_t tmp[RD_TILE_SIZE * RD_TILE_SIZE * RD_BYTES_PER_PIXEL];
    const size_t stride = (size_t)v->fb_w * RD_BYTES_PER_PIXEL;
    for (uint16_t i = 0; i < count; i++) {
        rd_tile_view t;
        if ((err = rd_proto_frame_read_tile(&r, v->fb_w, v->fb_h, &t)) != RD_OK) {
            return err;
        }
        const uint8_t *src = t.data;
        if (t.encoding == RD_TILE_XPRESS) {
            /* Descomprime fora do lock; o lock cobre só a cópia final. */
            if ((err = rd_decompress(comp, t.data, t.size, tmp, rd_rect_bytes(t.rect))) != RD_OK) {
                return err;
            }
            src = tmp;
        }
        rd_mutex_lock(v->fb_lock);
        rd_tile_unpack(v->fb, stride, t.rect, src);
        rd_mutex_unlock(v->fb_lock);
    }
    if (r.pos != r.len) {
        return RD_ERR_PROTOCOL;   /* sobra de bytes = mensagem malformada */
    }

    uint8_t ack[16];
    size_t ack_len = 0;
    rd_proto_write_ack(frame_id, ack, sizeof ack, &ack_len);
    if ((err = rd_viewer_send(v, ack, ack_len)) != RD_OK) {
        return err;
    }
    v->cb.event(v->cb.user, RD_VIEWER_FRAME, RD_OK);
    return RD_OK;
}

static rd_err rd_viewer_run(rd_viewer *v)
{
    rd_socket *s = NULL;
    rd_err err = rd_net_connect(v->host, v->port, RD_CONNECT_TIMEOUT_MS, &s);
    if (err != RD_OK) {
        return err;
    }

    /* Publica o socket sob o lock. Se o stop chegou durante o connect, o
     * stop já passou pelo lock e não vai fazer shutdown: encerramos aqui. */
    rd_mutex_lock(v->send_lock);
    bool stop_now = atomic_load(&v->stopping);
    if (!stop_now) {
        v->sock = s;
    }
    rd_mutex_unlock(v->send_lock);
    if (stop_now) {
        rd_net_close(&s);
        return RD_OK;
    }

    if ((err = rd_viewer_handshake(v, s)) != RD_OK) {
        return err;
    }
    v->cb.event(v->cb.user, RD_VIEWER_CONNECTED, RD_OK);

    rd_compressor *comp = NULL;
    if ((err = rd_compressor_create(&comp)) != RD_OK) {
        return err;
    }
    uint8_t *buf = NULL;   /* dono: esta função; liberado no fim */
    size_t cap = 0;
    while (!atomic_load(&v->stopping)) {
        rd_msg_header hdr;
        if ((err = rd_msg_recv_grow(s, &hdr, &buf, &cap)) != RD_OK) {
            break;
        }
        if (hdr.type == RD_MSG_SCREEN_INFO) {
            err = rd_viewer_on_screen(v, buf, hdr.length);
        } else if (hdr.type == RD_MSG_VIDEO_FRAME) {
            err = rd_viewer_on_frame(v, comp, buf, hdr.length);
        } else if (hdr.type == RD_MSG_BYE) {
            err = RD_ERR_CLOSED;   /* o host encerrou a sessão */
        }
        if (err != RD_OK) {
            break;
        }
    }
    free(buf);
    buf = NULL;
    rd_compressor_destroy(&comp);
    return atomic_load(&v->stopping) ? RD_OK : err;
}

static int rd_viewer_thread(void *arg)
{
    rd_viewer *v = arg;
    rd_err err = rd_viewer_run(v);
    v->cb.event(v->cb.user, RD_VIEWER_CLOSED, err);
    return 0;
}

rd_err rd_viewer_start(const char *host, uint16_t port, const rd_viewer_callbacks *cb,
                       rd_viewer **out)
{
    if (host == NULL || cb == NULL || cb->event == NULL || out == NULL ||
        strlen(host) >= RD_HOST_MAX) {
        return RD_ERR_INVALID_ARG;
    }
    *out = NULL;
    rd_viewer *v = calloc(1, sizeof *v);
    if (v == NULL) {
        return RD_ERR_NO_MEMORY;
    }
    memcpy(v->host, host, strlen(host) + 1);
    v->port = port;
    v->cb = *cb;
    atomic_init(&v->stopping, false);

    rd_err err = rd_mutex_create(&v->send_lock);
    if (err == RD_OK) {
        err = rd_mutex_create(&v->fb_lock);
    }
    if (err == RD_OK) {
        err = rd_thread_create(rd_viewer_thread, v, &v->thread);
    }
    if (err != RD_OK) {
        rd_mutex_destroy(&v->fb_lock);
        rd_mutex_destroy(&v->send_lock);
        free(v);
        return err;
    }
    *out = v;
    return RD_OK;
}

void rd_viewer_stop(rd_viewer **viewer)
{
    if (viewer == NULL || *viewer == NULL) {
        return;
    }
    rd_viewer *v = *viewer;
    atomic_store(&v->stopping, true);

    rd_mutex_lock(v->send_lock);
    if (v->sock != NULL) {
        uint8_t bye[RD_PROTO_HEADER_SIZE];
        size_t len = 0;
        rd_proto_write_bye(bye, sizeof bye, &len);
        rd_net_send_all(v->sock, bye, len);   /* melhor esforço */
        rd_net_shutdown(v->sock);             /* destrava o recv da thread de rede */
    }
    rd_mutex_unlock(v->send_lock);

    rd_thread_join(&v->thread, NULL);
    rd_net_close(&v->sock);   /* seguro: nenhuma outra thread usa mais o socket */
    rd_mutex_destroy(&v->send_lock);
    rd_mutex_destroy(&v->fb_lock);
    free(v->fb);
    free(v);
    *viewer = NULL;
}

rd_err rd_viewer_send_mouse(rd_viewer *v, const rd_msg_mouse *m)
{
    uint8_t buf[32];
    size_t len = 0;
    rd_err err = rd_proto_write_mouse(m, buf, sizeof buf, &len);
    return err == RD_OK ? rd_viewer_send(v, buf, len) : err;
}

rd_err rd_viewer_send_key(rd_viewer *v, const rd_msg_key *k)
{
    uint8_t buf[32];
    size_t len = 0;
    rd_err err = rd_proto_write_key(k, buf, sizeof buf, &len);
    return err == RD_OK ? rd_viewer_send(v, buf, len) : err;
}

bool rd_viewer_lock_frame(rd_viewer *v, const uint8_t **pixels, uint32_t *w, uint32_t *h)
{
    rd_mutex_lock(v->fb_lock);
    if (v->fb == NULL) {
        rd_mutex_unlock(v->fb_lock);
        return false;
    }
    *pixels = v->fb;
    *w = v->fb_w;
    *h = v->fb_h;
    return true;
}

void rd_viewer_unlock_frame(rd_viewer *v)
{
    rd_mutex_unlock(v->fb_lock);
}
