#include "rd/session/viewer.h"

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

#include "msg_io.h"
#include "relay_client.h"
#include "rd/base/log.h"
#include "rd/codec/color.h"
#include "rd/codec/tiles.h"
#include "rd/crypto/tls.h"
#include "rd/platform/compress.h"
#include "rd/platform/h264.h"
#include "rd/platform/net.h"
#include "rd/platform/thread.h"

#define RD_VIEWER_CAPS (RD_CAP_VIDEO_TILES | RD_CAP_INPUT_MOUSE | RD_CAP_INPUT_KEY | \
                        RD_CAP_MULTI_MONITOR)

enum {
    RD_CONNECT_TIMEOUT_MS = 5000,
    RD_TLS_HANDSHAKE_MS = 10000,
    /* O host só responde depois que o usuário dele clicar em "Sim". */
    RD_CONSENT_TIMEOUT_MS = 60000,
    RD_AUTH_REPLY_TIMEOUT_MS = 30000,   /* o host calcula o PBKDF2 (~0,5 s) */
    RD_HOST_MAX = 256
};

struct rd_viewer {
    char host[RD_HOST_MAX];   /* IP/nome (rede local) ou ID canônico (via servidor) */
    uint16_t port;
    /* Via servidor (M4): conecta no servidor e pede o ID em `host`. */
    bool via_relay;
    char relay[RD_HOST_MAX];
    uint16_t relay_port;
    /* Cano ainda esperando o host atender: publicado para o stop poder
     * cancelar a espera. Liberado SÓ pelo stop, depois do join (igual ao tls). */
    _Atomic(rd_socket *) dial;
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

    /* H.264: só a thread de rede usa (fora do lock); liberados após o join.
     * fb_back recebe o frame convertido e troca de lugar com fb sob o lock
     * (double buffering: a UI nunca espera uma conversão de 1080p). */
    rd_h264_dec *dec;      /* NULL = este viewer não anunciou H.264 */
    uint8_t *fb_back;
    uint8_t *nv12;
    bool need_key;         /* decoder perdeu o fio: descarta até o próximo keyframe */
    atomic_bool h264_active;

    /* Telas do host: escritas pela rede, lidas pela UI (sob fb_lock, cópia curta). */
    rd_msg_monitors monitors;
    bool have_monitors;

    /* Senha do acesso não supervisionado (vazia = pedir aceite). Zerada logo
     * depois de enviada: não fica na memória durante a sessão. */
    char password[RD_MAX_PASSWORD + 1];
    size_t password_len;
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
    if (v->via_relay) {
        /* Conectando pelo ID, a conferência é automática: o ID que a pessoa
         * DIGITOU tem que ser exatamente o derivado da chave que o host provou
         * ter. Um servidor malicioso que nos ligasse a outro PC cai aqui. É a
         * mesma checagem que a pessoa faria olhando a tela do outro PC. */
        char got[RD_ID_STR_SIZE];
        rd_fp_to_id(fp, got);
        if (strcmp(got, v->host) != 0) {
            rd_log_write(RD_LOG_WARN, "viewer", "relay gave us %s instead of %s", got, v->host);
            return RD_ERR_UNTRUSTED;
        }
    } else if (!v->cb.verify(v->cb.user, v->host, fp)) {
        return RD_ERR_UNTRUSTED;   /* o usuário não confirmou o ID: nem manda o HELLO */
    }
    if (atomic_load(&v->stopping)) {
        return RD_OK;
    }

    uint8_t buf[64];
    size_t len = 0;
    const bool with_password = v->password_len > 0;
    uint64_t caps = RD_VIEWER_CAPS | (v->dec != NULL ? RD_CAP_VIDEO_H264 : 0u) |
                    (with_password ? RD_CAP_AUTH_PASSWORD : 0u);
    rd_proto_write_hello(&(rd_msg_hello){ RD_PROTO_VERSION, RD_ROLE_VIEWER, caps },
                         buf, sizeof buf, &len);
    if ((err = rd_tls_send_all(t, buf, len)) != RD_OK) {
        return err;
    }

    rd_msg_header hdr;
    if (with_password) {
        /* Senha só vai DEPOIS de confirmarmos a identidade do host (acima):
         * nunca entregamos a senha a um impostor. E vai dentro do TLS. */
        uint8_t abuf[RD_PROTO_HEADER_SIZE + 1 + RD_MAX_PASSWORD];
        err = rd_proto_write_auth(v->password, v->password_len, abuf, sizeof abuf, &len);
        if (err == RD_OK) {
            err = rd_tls_send_all(t, abuf, len);
        }
        memset(abuf, 0, sizeof abuf);
        memset(v->password, 0, sizeof v->password);
        v->password_len = 0;
        if (err != RD_OK) {
            return err;
        }
        v->cb.event(v->cb.user, RD_VIEWER_AUTHENTICATING, RD_OK);
        rd_auth_status st = RD_AUTH_WRONG;
        if ((err = rd_msg_recv(t, &hdr, buf, sizeof buf, RD_AUTH_REPLY_TIMEOUT_MS)) != RD_OK) {
            return err;
        }
        if (hdr.type != RD_MSG_AUTH_RESULT || rd_proto_read_auth_result(buf, hdr.length, &st) != RD_OK) {
            return RD_ERR_PROTOCOL;
        }
        if (st == RD_AUTH_WRONG) {
            return RD_ERR_AUTH;
        }
        if (st == RD_AUTH_LOCKED) {
            return RD_ERR_LOCKED;
        }
        if (st == RD_AUTH_DISABLED) {
            /* Lá o acesso não supervisionado está desligado: cai no aceite manual. */
            v->cb.event(v->cb.user, RD_VIEWER_AWAITING_CONSENT, RD_ERR_DENIED);
        }
        /* RD_AUTH_OK: o HELLO do host vem logo em seguida, sem pedido de aceite. */
    } else {
        /* Avisa a UI: a partir daqui quem decide é o usuário do OUTRO computador. */
        v->cb.event(v->cb.user, RD_VIEWER_AWAITING_CONSENT, RD_OK);
    }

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
    if (v->dec != NULL) {
        /* Buffers do H.264 (só esta thread usa): recriados junto com a resolução. */
        free(v->fb_back);
        free(v->nv12);
        v->fb_back = calloc((size_t)m.width * m.height, RD_BYTES_PER_PIXEL);
        v->nv12 = (m.width | m.height) & 1u ? NULL : malloc(rd_nv12_size(m.width, m.height));
        v->need_key = true;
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

static rd_err rd_viewer_send_ack(rd_viewer *v, uint32_t frame_id)
{
    uint8_t ack[16];
    size_t ack_len = 0;
    rd_proto_write_ack(frame_id, ack, sizeof ack, &ack_len);
    return rd_viewer_send(v, ack, ack_len);
}

static rd_err rd_viewer_on_h264(rd_viewer *v, const uint8_t *p, size_t len)
{
    uint32_t frame_id = 0;
    bool key = false;
    const uint8_t *data = NULL;
    size_t data_len = 0;
    rd_err err = rd_proto_read_h264(p, len, &frame_id, &key, &data, &data_len);
    if (err != RD_OK || v->dec == NULL || v->fb == NULL || v->fb_back == NULL || v->nv12 == NULL) {
        return RD_ERR_PROTOCOL;   /* H.264 sem termos anunciado/sem SCREEN_INFO */
    }
    atomic_store(&v->h264_active, true);

    bool got = false;
    if (!v->need_key || key) {
        err = rd_h264_dec_decode(v->dec, data, data_len, v->nv12, v->fb_w, v->fb_h, &got);
        if (err == RD_ERR_PROTOCOL || err == RD_ERR_BUSY) {
            /* Bitstream que o decoder não engoliu: pede um keyframe e segue
             * (a imagem fica parada um instante, a sessão não cai). */
            rd_log_write(RD_LOG_WARN, "viewer", "h264 decode failed (%s): requesting keyframe",
                         rd_err_str(err));
            v->need_key = true;
            uint8_t req[RD_PROTO_HEADER_SIZE];
            size_t req_len = 0;
            rd_proto_write_keyframe_req(req, sizeof req, &req_len);
            err = rd_viewer_send(v, req, req_len);
        } else if (err == RD_OK && key) {
            v->need_key = false;
        }
        if (err != RD_OK) {
            return err;
        }
    }
    if (got) {
        /* Converte FORA do lock; dentro dele só a troca de dois ponteiros. */
        rd_nv12_to_bgra(v->nv12, v->fb_w, v->fb_h, v->fb_back, (size_t)v->fb_w * RD_BYTES_PER_PIXEL);
        rd_mutex_lock(v->fb_lock);
        uint8_t *shown = v->fb;
        v->fb = v->fb_back;
        rd_mutex_unlock(v->fb_lock);
        v->fb_back = shown;
    }
    /* ACK sempre (mesmo sem imagem): o host só manda o próximo depois dele. */
    if ((err = rd_viewer_send_ack(v, frame_id)) != RD_OK) {
        return err;
    }
    if (got) {
        v->cb.event(v->cb.user, RD_VIEWER_FRAME, RD_OK);
    }
    return RD_OK;
}

/* Via servidor: pede o host pelo ID e espera ele atender. Em RD_OK, *out é o
 * cano até o host (posse do chamador). */
static rd_err rd_viewer_dial_relay(rd_viewer *v, rd_socket **out)
{
    rd_socket *s = NULL;
    rd_err err = rd_relay_dial_begin(v->relay, v->relay_port, v->host, &s);
    if (err != RD_OK) {
        return err;
    }
    /* Mesmo protocolo do tls: publica, depois confere `stopping`. Quem libera
     * o socket publicado é o stop (depois do join), nunca esta thread. */
    atomic_store(&v->dial, s);
    if (atomic_load(&v->stopping)) {
        return RD_ERR_CLOSED;
    }
    if ((err = rd_relay_dial_finish(s)) != RD_OK) {
        return err;
    }
    /* O rd_tls_create vai assumir o socket: tira da vista do stop antes. A
     * janela sem cancelamento é só a criação do TLS (sem rede). */
    *out = atomic_exchange(&v->dial, NULL);
    return RD_OK;
}

static rd_err rd_viewer_run(rd_viewer *v)
{
    rd_socket *s = NULL;
    rd_err err = v->via_relay ? rd_viewer_dial_relay(v, &s)
                              : rd_net_connect(v->host, v->port, RD_CONNECT_TIMEOUT_MS, &s);
    if (err != RD_OK) {
        /* Timeout AQUI significa "o PC nem respondeu" (firewall/IP), diferente de
         * um timeout mais adiante (ninguém clicou no pedido): códigos separados
         * para a UI dar o diagnóstico certo. (Via servidor, TIMEOUT = o host não
         * atendeu; o servidor sem resposta já vem como UNREACHABLE.) */
        return (err == RD_ERR_TIMEOUT && !v->via_relay) ? RD_ERR_UNREACHABLE : err;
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
        } else if (hdr.type == RD_MSG_VIDEO_H264) {
            err = rd_viewer_on_h264(v, buf, hdr.length);
        } else if (hdr.type == RD_MSG_MONITOR_LIST) {
            rd_msg_monitors m;
            if ((err = rd_proto_read_monitors(buf, hdr.length, &m)) == RD_OK) {
                rd_mutex_lock(v->fb_lock);   /* seção curta: copiar ~200 bytes */
                v->monitors = m;
                v->have_monitors = true;
                rd_mutex_unlock(v->fb_lock);
                v->cb.event(v->cb.user, RD_VIEWER_MONITORS, RD_OK);
            }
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
    /* O decoder nasce e morre NESTA thread (COM/Media Foundation são por
     * thread). Sem decoder, simplesmente não anunciamos H.264: o host manda tiles. */
    if (getenv("RDESK_NO_H264") == NULL && rd_h264_dec_create(&v->dec) != RD_OK) {
        rd_log_write(RD_LOG_WARN, "viewer", "H.264 decoder unavailable, asking for tiles");
    }
    rd_err err = rd_viewer_run(v);
    rd_h264_dec_destroy(&v->dec);
    /* Parada pedida pela UI não é erro (nada de "conexão perdida" na tela). */
    v->cb.event(v->cb.user, RD_VIEWER_CLOSED, atomic_load(&v->stopping) ? RD_OK : err);
    return 0;
}

static rd_err rd_viewer_launch(const char *host, uint16_t port, const char *relay, uint16_t relay_port,
                               const rd_identity *id, const char *password,
                               const rd_viewer_callbacks *cb, rd_viewer **out)
{
    size_t pw_len = password ? strlen(password) : 0;
    if (host == NULL || id == NULL || cb == NULL || cb->event == NULL || cb->verify == NULL ||
        out == NULL || strlen(host) >= RD_HOST_MAX || pw_len > RD_MAX_PASSWORD ||
        (relay != NULL && strlen(relay) >= RD_HOST_MAX)) {
        return RD_ERR_INVALID_ARG;
    }
    *out = NULL;
    rd_viewer *v = calloc(1, sizeof *v);
    if (v == NULL) {
        return RD_ERR_NO_MEMORY;
    }
    memcpy(v->host, host, strlen(host) + 1);
    if (pw_len > 0) {
        memcpy(v->password, password, pw_len);   /* buffer zerado pelo calloc: já termina em '\0' */
        v->password_len = pw_len;
    }
    v->port = port;
    if (relay != NULL) {
        v->via_relay = true;
        memcpy(v->relay, relay, strlen(relay) + 1);
        v->relay_port = relay_port;
    }
    v->id = id;
    v->cb = *cb;
    atomic_init(&v->stopping, false);
    atomic_init(&v->tls, NULL);
    atomic_init(&v->dial, NULL);
    atomic_init(&v->ready, false);
    atomic_init(&v->h264_active, false);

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

rd_err rd_viewer_start(const char *host, uint16_t port, const rd_identity *id,
                       const char *password, const rd_viewer_callbacks *cb, rd_viewer **out)
{
    return rd_viewer_launch(host, port, NULL, 0, id, password, cb, out);
}

rd_err rd_viewer_start_relay(const char *relay, uint16_t relay_port, const char *target_id,
                             const rd_identity *id, const char *password,
                             const rd_viewer_callbacks *cb, rd_viewer **out)
{
    char canon[RD_ID_STR_SIZE];
    if (relay == NULL || relay[0] == '\0' || !rd_id_normalize(target_id, canon)) {
        return RD_ERR_INVALID_ARG;
    }
    return rd_viewer_launch(canon, 0, relay, relay_port, id, password, cb, out);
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
    rd_socket *dial = atomic_load(&v->dial);
    if (dial != NULL) {
        rd_net_shutdown(dial);              /* destrava a espera pelo host (via servidor) */
    }

    rd_thread_join(&v->thread, NULL);
    t = atomic_exchange(&v->tls, NULL);
    rd_tls_close(&t);   /* seguro: nenhuma outra thread usa mais a conexão */
    dial = atomic_exchange(&v->dial, NULL);
    rd_net_close(&dial);   /* só sobra se a conexão via servidor falhou antes do TLS */
    rd_mutex_destroy(&v->fb_lock);
    free(v->fb);
    free(v->fb_back);
    free(v->nv12);
    memset(v->password, 0, sizeof v->password);   /* caso a conexão tenha caído antes do envio */
    free(v);
    *viewer = NULL;
}

bool rd_viewer_is_h264(const rd_viewer *v)
{
    return v != NULL && atomic_load(&v->h264_active);
}

bool rd_viewer_get_monitors(rd_viewer *v, rd_msg_monitors *out)
{
    rd_mutex_lock(v->fb_lock);
    bool have = v->have_monitors;
    if (have) {
        *out = v->monitors;
    }
    rd_mutex_unlock(v->fb_lock);
    return have;
}

rd_err rd_viewer_select_monitor(rd_viewer *v, uint8_t index)
{
    uint8_t buf[RD_PROTO_HEADER_SIZE + 1];
    size_t len = 0;
    rd_err err = rd_proto_write_monitor_select(index, buf, sizeof buf, &len);
    return err == RD_OK ? rd_viewer_send(v, buf, len) : err;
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
