#include "rd/platform/net.h"

#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <winsock2.h>
#include <ws2tcpip.h>

struct rd_socket {
    SOCKET s;
};

/* FIONBIO é definido como unsigned nos headers, mas ioctlsocket recebe long. */
static int rd_set_nonblocking(SOCKET s, bool on)
{
    u_long v = on ? 1u : 0u;
    return ioctlsocket(s, (long)FIONBIO, &v);
}

static rd_socket *rd_socket_wrap(SOCKET s)
{
    rd_socket *w = malloc(sizeof *w);
    if (w == NULL) {
        closesocket(s);
        return NULL;
    }
    w->s = s;
    return w;
}

/*
 * TCP_NODELAY desliga o algoritmo de Nagle, que segura pacotes pequenos por
 * até ~200 ms esperando juntar mais dados. Para input remoto (um clique, uma
 * tecla), essa espera seria percebida como lag; por isso sempre desligamos.
 */
static void rd_socket_tune(SOCKET s)
{
    BOOL on = TRUE;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&on, sizeof on);
    int buf = 4 * 1024 * 1024;   /* buffers maiores: frames de vídeo são grandes */
    setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char *)&buf, sizeof buf);
    setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char *)&buf, sizeof buf);
}

rd_err rd_net_init(void)
{
    WSADATA wsa;
    return WSAStartup(MAKEWORD(2, 2), &wsa) == 0 ? RD_OK : RD_ERR_PLATFORM;
}

void rd_net_cleanup(void)
{
    WSACleanup();
}

rd_err rd_net_listen(uint16_t port, rd_socket **out)
{
    if (out == NULL) {
        return RD_ERR_INVALID_ARG;
    }
    *out = NULL;

    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        return RD_ERR_PLATFORM;
    }
    /* SO_EXCLUSIVEADDRUSE: impede que outro processo "roube" a porta com
     * SO_REUSEADDR enquanto escutamos (proteção padrão recomendada no Windows). */
    BOOL excl = TRUE;
    setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&excl, sizeof excl);

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_ANY);

    if (bind(s, (struct sockaddr *)&addr, sizeof addr) != 0) {
        int e = WSAGetLastError();
        closesocket(s);
        return (e == WSAEADDRINUSE || e == WSAEACCES) ? RD_ERR_BUSY : RD_ERR_PLATFORM;
    }
    if (listen(s, 4) != 0) {
        closesocket(s);
        return RD_ERR_PLATFORM;
    }
    *out = rd_socket_wrap(s);
    return *out ? RD_OK : RD_ERR_NO_MEMORY;
}

rd_err rd_net_accept(rd_socket *listener, uint32_t timeout_ms, rd_socket **out,
                     char peer[RD_NET_ADDR_MAX])
{
    if (listener == NULL || out == NULL) {
        return RD_ERR_INVALID_ARG;
    }
    *out = NULL;

    /* select() com timeout: a thread volta periodicamente para checar se
     * deve parar, sem precisar fechar o socket por baixo dela (o que seria
     * use-after-free entre threads). */
    fd_set rd;
    FD_ZERO(&rd);
    FD_SET(listener->s, &rd);
    struct timeval tv = { .tv_sec = (long)(timeout_ms / 1000u),
                          .tv_usec = (long)(timeout_ms % 1000u) * 1000L };
    int n = select(0, &rd, NULL, NULL, &tv);
    if (n == 0) {
        return RD_ERR_TIMEOUT;
    }
    if (n < 0) {
        return RD_ERR_PLATFORM;
    }

    struct sockaddr_storage ss;
    int ss_len = sizeof ss;
    SOCKET c = accept(listener->s, (struct sockaddr *)&ss, &ss_len);
    if (c == INVALID_SOCKET) {
        return RD_ERR_PLATFORM;
    }
    rd_socket_tune(c);

    if (peer != NULL) {
        peer[0] = '\0';
        getnameinfo((struct sockaddr *)&ss, (socklen_t)ss_len, peer, RD_NET_ADDR_MAX,
                    NULL, 0, NI_NUMERICHOST);
    }
    *out = rd_socket_wrap(c);
    return *out ? RD_OK : RD_ERR_NO_MEMORY;
}

/* connect não bloqueante + select: limita a espera (o padrão do Windows é ~21 s). */
static rd_err rd_connect_one(const struct addrinfo *ai, uint32_t timeout_ms, SOCKET *out)
{
    SOCKET s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (s == INVALID_SOCKET) {
        return RD_ERR_PLATFORM;
    }
    rd_set_nonblocking(s, true);

    rd_err result = RD_ERR_PLATFORM;
    if (connect(s, ai->ai_addr, (int)ai->ai_addrlen) == 0) {
        result = RD_OK;
    } else if (WSAGetLastError() == WSAEWOULDBLOCK) {
        fd_set wr, ex;
        FD_ZERO(&wr);
        FD_ZERO(&ex);
        FD_SET(s, &wr);
        FD_SET(s, &ex);
        struct timeval tv = { .tv_sec = (long)(timeout_ms / 1000u),
                              .tv_usec = (long)(timeout_ms % 1000u) * 1000L };
        int n = select(0, NULL, &wr, &ex, &tv);
        if (n == 0) {
            result = RD_ERR_TIMEOUT;     /* nenhuma resposta: firewall descartando ou IP errado */
        } else if (n > 0 && FD_ISSET(s, &wr)) {
            result = RD_OK;
        } else if (n > 0) {
            /* A conexão falhou: o motivo exato está em SO_ERROR. Distinguir
             * "recusada" de "sem resposta" diz ao usuário ONDE está o problema. */
            int so_err = 0;
            int so_len = sizeof so_err;
            getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&so_err, &so_len);
            if (so_err == WSAECONNREFUSED) {
                result = RD_ERR_NOT_FOUND;   /* o PC respondeu, mas nada escuta na porta */
            } else if (so_err == WSAEHOSTUNREACH || so_err == WSAENETUNREACH ||
                       so_err == WSAETIMEDOUT) {
                result = RD_ERR_TIMEOUT;
            }
        }
    }

    if (result != RD_OK) {
        closesocket(s);
        return result;
    }
    rd_set_nonblocking(s, false);   /* volta ao modo bloqueante */
    *out = s;
    return RD_OK;
}

rd_err rd_net_connect(const char *host, uint16_t port, uint32_t timeout_ms, rd_socket **out)
{
    if (host == NULL || out == NULL) {
        return RD_ERR_INVALID_ARG;
    }
    *out = NULL;

    char port_str[8];
    snprintf(port_str, sizeof port_str, "%u", (unsigned)port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    struct addrinfo *list = NULL;
    if (getaddrinfo(host, port_str, &hints, &list) != 0) {
        return RD_ERR_INVALID_ARG;   /* endereço inválido ou nome não resolvido */
    }

    rd_err result = RD_ERR_PLATFORM;
    SOCKET s = INVALID_SOCKET;
    for (const struct addrinfo *ai = list; ai != NULL; ai = ai->ai_next) {
        result = rd_connect_one(ai, timeout_ms, &s);
        if (result == RD_OK) {
            break;
        }
    }
    freeaddrinfo(list);
    if (result != RD_OK) {
        return result;
    }
    rd_socket_tune(s);
    *out = rd_socket_wrap(s);
    return *out ? RD_OK : RD_ERR_NO_MEMORY;
}

rd_err rd_net_send_all(rd_socket *s, const void *buf, size_t len)
{
    const char *p = buf;
    while (len > 0) {
        int chunk = len > INT_MAX ? INT_MAX : (int)len;
        int n = send(s->s, p, chunk, 0);
        if (n <= 0) {
            return RD_ERR_CLOSED;
        }
        p += n;
        len -= (size_t)n;
    }
    return RD_OK;
}

rd_err rd_net_recv_all(rd_socket *s, void *buf, size_t len)
{
    char *p = buf;
    while (len > 0) {
        int chunk = len > INT_MAX ? INT_MAX : (int)len;
        int n = recv(s->s, p, chunk, 0);
        if (n == 0) {
            return RD_ERR_CLOSED;
        }
        if (n < 0) {
            return WSAGetLastError() == WSAETIMEDOUT ? RD_ERR_TIMEOUT : RD_ERR_CLOSED;
        }
        p += n;
        len -= (size_t)n;
    }
    return RD_OK;
}

rd_err rd_net_set_recv_timeout(rd_socket *s, uint32_t timeout_ms)
{
    DWORD t = timeout_ms;
    return setsockopt(s->s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&t, sizeof t) == 0
               ? RD_OK : RD_ERR_PLATFORM;
}

rd_err rd_net_set_nonblocking(rd_socket *s, bool on)
{
    if (s == NULL) {
        return RD_ERR_INVALID_ARG;
    }
    return rd_set_nonblocking(s->s, on) == 0 ? RD_OK : RD_ERR_PLATFORM;
}

rd_err rd_net_send_some(rd_socket *s, const void *buf, size_t len, size_t *sent)
{
    *sent = 0;
    int chunk = len > INT_MAX ? INT_MAX : (int)len;
    int n = send(s->s, buf, chunk, 0);
    if (n > 0) {
        *sent = (size_t)n;
        return RD_OK;
    }
    return (n < 0 && WSAGetLastError() == WSAEWOULDBLOCK) ? RD_ERR_WOULD_BLOCK : RD_ERR_CLOSED;
}

rd_err rd_net_recv_some(rd_socket *s, void *buf, size_t len, size_t *got)
{
    *got = 0;
    int chunk = len > INT_MAX ? INT_MAX : (int)len;
    int n = recv(s->s, buf, chunk, 0);
    if (n > 0) {
        *got = (size_t)n;
        return RD_OK;
    }
    return (n < 0 && WSAGetLastError() == WSAEWOULDBLOCK) ? RD_ERR_WOULD_BLOCK : RD_ERR_CLOSED;
}

rd_err rd_net_wait(rd_socket *s, bool want_write, uint32_t timeout_ms)
{
    /* O conjunto de exceção também acorda o select quando a conexão cai ou
     * quando outra thread chama rd_net_shutdown(): ninguém fica preso aqui. */
    fd_set io, ex;
    FD_ZERO(&io);
    FD_ZERO(&ex);
    FD_SET(s->s, &io);
    FD_SET(s->s, &ex);
    struct timeval tv = { .tv_sec = (long)(timeout_ms / 1000u),
                          .tv_usec = (long)(timeout_ms % 1000u) * 1000L };
    int n = select(0, want_write ? NULL : &io, want_write ? &io : NULL, &ex, &tv);
    if (n == 0) {
        return RD_ERR_TIMEOUT;
    }
    return n > 0 ? RD_OK : RD_ERR_PLATFORM;
}

void rd_net_shutdown(rd_socket *s)
{
    if (s != NULL) {
        shutdown(s->s, SD_BOTH);   /* destrava send/recv de outras threads */
    }
}

void rd_net_close(rd_socket **s)
{
    if (s != NULL && *s != NULL) {
        closesocket((*s)->s);
        free(*s);
        *s = NULL;
    }
}

rd_err rd_net_local_addresses(char *buf, size_t cap)
{
    if (buf == NULL || cap == 0) {
        return RD_ERR_INVALID_ARG;
    }
    buf[0] = '\0';

    char host[256];
    if (gethostname(host, sizeof host) != 0) {
        return RD_ERR_PLATFORM;
    }
    struct addrinfo hints;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *list = NULL;
    if (getaddrinfo(host, NULL, &hints, &list) != 0) {
        return RD_ERR_PLATFORM;
    }

    size_t used = 0;
    for (const struct addrinfo *ai = list; ai != NULL; ai = ai->ai_next) {
        char ip[RD_NET_ADDR_MAX];
        if (getnameinfo(ai->ai_addr, (socklen_t)ai->ai_addrlen, ip, sizeof ip, NULL, 0,
                        NI_NUMERICHOST) != 0 || strncmp(ip, "127.", 4) == 0) {
            continue;
        }
        int n = snprintf(buf + used, cap - used, "%s%s", used ? ", " : "", ip);
        if (n < 0 || (size_t)n >= cap - used) {
            break;   /* sem espaço: mantém o que já coube */
        }
        used += (size_t)n;
    }
    freeaddrinfo(list);
    return RD_OK;
}
