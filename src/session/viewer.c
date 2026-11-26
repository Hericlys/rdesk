#include "rd/session/viewer.h"

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

#include "msg_io.h"
#include "rd/codec/tiles.h"
#include "rd/crypto/tls.h"
#include "rd/platform/compress.h"
#include "rd/platform/net.h"
#include "rd/platform/thread.h"

#define RD_VIEWER_CAPS (RD_CAP_VIDEO_TILES | RD_CAP_INPUT_MOUSE | RD_CAP_INPUT_KEY)

enum {
    RD_CONNECT_TIMEOUT_MS = 5000,
    RD_TLS_HANDSHAKE_MS = 10000,
    /* O host só responde depois que o usuário dele clicar em "Sim". */
    RD_CONSENT_TIMEOUT_MS = 60000,
    RD_HOST_MAX = 256
};

struct rd_viewer {
    char host[RD_HOST_MAX];
    uint16_t port;
    const rd_identity *id;          /* emprestada */
    rd_viewer_callbacks cb;
    rd_thread *thread;
    atomic_bool stopping;

    /*
     * Conexão: criada pela thread de rede, publicada num ponteiro ATÔMICO e
     * liberada SÓ por rd_viewer_stop() depois do join. Com isso qualquer thread
     * pode enviar sem um mutex próprio do viewer: os envios já são
     * serializados pelo lock interno do TLS (evita lock aninhado).
     */
    _Atomic(rd_tls *) tls;
    atomic_bool ready;              /* host aceitou: input liberado */

    /* fb_lock: protege o framebuffer, escrito pela rede e lido pela UI. */
    rd_mutex *fb_lock;
    uint8_t *fb;
    uint32_t fb_w, fb_h;
};

static rd_err rd_viewer_send(rd_viewer *v, const uint8_t *buf, size_t len)
{
    rd_tls *t = atomic_load(&v->tls);
    if (t == NULL || !atomic_load(&v->ready)) {
        return RD_ERR_CLOSED;   /* antes do "sim" do host nada sai daqui */
    }
    return rd_tls_send_all(t, buf, len);
}

/* TLS + verificação da chave do host + troca de HELLO. */
static rd_err rd_viewer_handshake(rd_viewer *v, rd_tls *t)
{
    rd_err err = rd_tls_handshake(t, RD_TLS_HANDSHAKE_MS);
    if (err != RD_OK) {
        return err;
    }
    uint8_t fp[RD_FP_SIZE];
    rd_tls_peer_fingerprint(t, fp);
    if (!v->cb.verify(v->cb.user, v->host, fp)) {
        return RD_ERR_UNTRUSTED;   /* o usuário não confirmou o ID: nem manda o HELLO */
    }
    if (atomic_load(&v->stopping)) {
        return RD_OK;
    }

    uint8_t buf[64];
    size_t len = 0;
    rd_proto_write_hello(&(rd_msg_hello){ RD_PROTO_VERSION, RD_ROLE_VIEWER, RD_VIEWER_CAPS },
                         buf, sizeof buf, &len);
    if ((err = rd_tls_send_all(t, buf, len)) != RD_OK) {
        return err;
    }

    rd_msg_header hdr;
    err = rd_msg_recv(t, &hdr, buf, sizeof buf, RD_CONSENT_TIMEOUT_MS);
    if (err != RD_OK) {
        /* O host fecha a conexão sem responder quando o usuário recusa. */
        return err == RD_ERR_CLOSED ? RD_ERR_DENIED : err;
    }
    rd_msg_hello hello;
    if (hdr.type != RD_MSG_HELLO || rd_proto_read_hello(buf, hdr.length, &hello) != RD_OK ||
        hello.role != RD_ROLE_HOST) {
        return RD_ERR_PROTOCOL;
    }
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
    rd_tls *t = NULL;
    if ((err = rd_tls_create(&s, v->id, RD_TLS_CLIENT, &t)) != RD_OK) {   /* s vira posse do TLS */
        return err;
    }
    /*
     * Publica e DEPOIS confere `stopping`; o stop faz o inverso (marca e depois
     * lê o ponteiro). Com atômicos seq_cst, pelo menos um dos dois enxerga o
     * outro: ou o stop vê a conexão e faz shutdown, ou nós vemos o stop e
     * saímos. Em ambos os casos quem libera é o stop, depois do join.
     */
    atomic_store(&v->tls, t);
    if (atomic_load(&v->stopping)) {
        return RD_OK;
    }

    if ((err = rd_viewer_handshake(v, t)) != RD_OK || atomic_load(&v->stopping)) {
        return err;
    }
    atomic_store(&v->ready, true);
    v->cb.event(v->cb.user, RD_VIEWER_CONNECTED, RD_OK);

    rd_compressor *comp = NULL;
    if ((err = rd_compressor_create(&comp)) != RD_OK) {
        return err;
    }
    uint8_t *buf = NULL;   /* dono: esta função; liberado no fim */
    size_t cap = 0;
    while (!atomic_load(&v->stopping)) {
        rd_msg_header hdr;
        if ((err = rd_msg_recv_grow(t, &hdr, &buf, &cap)) != RD_OK) {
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
    return err;
}

static int rd_viewer_thread(void *arg)
{
    rd_viewer *v = arg;
    rd_err err = rd_viewer_run(v);
    /* Parada pedida pela UI não é erro (nada de "conexão perdida" na tela). */
    v->cb.event(v->cb.user, RD_VIEWER_CLOSED, atomic_load(&v->stopping) ? RD_OK : err);
    return 0;
}

rd_err rd_viewer_start(const char *host, uint16_t port, const rd_identity *id,
                       const rd_viewer_callbacks *cb, rd_viewer **out)
{
    if (host == NULL || id == NULL || cb == NULL || cb->event == NULL || cb->verify == NULL ||
        out == NULL || strlen(host) >= RD_HOST_MAX) {
        return RD_ERR_INVALID_ARG;
    }
    *out = NULL;
    rd_viewer *v = calloc(1, sizeof *v);
    if (v == NULL) {
        return RD_ERR_NO_MEMORY;
    }
    memcpy(v->host, host, strlen(host) + 1);
    v->port = port;
    v->id = id;
    v->cb = *cb;
    atomic_init(&v->stopping, false);
    atomic_init(&v->tls, NULL);
    atomic_init(&v->ready, false);

    rd_err err = rd_mutex_create(&v->fb_lock);
    if (err == RD_OK) {
        err = rd_thread_create(rd_viewer_thread, v, &v->thread);
    }
    if (err != RD_OK) {
        rd_mutex_destroy(&v->fb_lock);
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

    rd_tls *t = atomic_load(&v->tls);
    if (t != NULL) {
        if (atomic_load(&v->ready)) {
            uint8_t bye[RD_PROTO_HEADER_SIZE];
            size_t len = 0;
            rd_proto_write_bye(bye, sizeof bye, &len);
            rd_tls_send_all(t, bye, len);   /* melhor esforço */
        }
        rd_tls_shutdown(t);                 /* destrava o recv/handshake da thread de rede */
    }

    rd_thread_join(&v->thread, NULL);
    t = atomic_exchange(&v->tls, NULL);
    rd_tls_close(&t);   /* seguro: nenhuma outra thread usa mais a conexão */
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
