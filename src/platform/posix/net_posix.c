/*
 * Sockets TCP para Linux (e outros POSIX): mesma interface de net_win32.c.
 *
 * Diferenças importantes em relação ao Windows, explicadas onde aparecem:
 *   - poll() no lugar de select(): select() só aceita descritores < 1024
 *     (FD_SETSIZE). Um servidor com muitas conexões passa disso fácil, e
 *     FD_SET num descritor maior escreve fora do array (corrupção de memória).
 *   - MSG_NOSIGNAL: no Linux, send() num socket que o outro lado fechou
 *     dispara SIGPIPE, que por padrão MATA o processo. Um cliente caindo no
 *     meio de uma sessão não pode derrubar o servidor inteiro.
 *   - EINTR: chamadas bloqueantes podem voltar "interrompidas" por um sinal
 *     (ex.: Ctrl+C); nesse caso só tentamos de novo.
 */

/* _DEFAULT_SOURCE: com -std=c17 estrito a glibc esconde getifaddrs, NI_* etc. */
#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "rd/platform/net.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#ifdef MSG_NOSIGNAL
#define RD_SEND_FLAGS MSG_NOSIGNAL
#else
#define RD_SEND_FLAGS 0   /* macOS/BSD: usa SO_NOSIGPIPE no socket (rd_socket_tune) */
#endif

struct rd_socket {
    int fd;
};

static int rd_set_nonblocking(int fd, bool on)
{
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return -1;
    }
    flags = on ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK);
    return fcntl(fd, F_SETFL, flags);
}

/* FD_CLOEXEC: o descritor não vaza para processos filhos (se um dia o
 * servidor executar outro programa, ele não herda as conexões dos clientes). */
static void rd_set_cloexec(int fd)
{
    int flags = fcntl(fd, F_GETFD, 0);
    if (flags >= 0) {
        fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
    }
}

static rd_socket *rd_socket_wrap(int fd)
{
    rd_socket *w = malloc(sizeof *w);
    if (w == NULL) {
        close(fd);
        return NULL;
    }
    w->fd = fd;
    return w;
}

/* Sem Nagle (latência do input), como no Windows. Mas aqui NÃO fixamos o
 * tamanho dos buffers (SO_SNDBUF/SO_RCVBUF): no Linux, fixar desliga o ajuste
 * automático do kernel (que cresce até 4-6 MB conforme a conexão precisa) e
 * ainda limita o valor a net.core.[rw]mem_max (~208 KB no Ubuntu). Ou seja,
 * pedir 4 MB resultaria em buffers MENORES. Deixar no automático também
 * economiza memória no servidor: conexão parada usa buffer pequeno. */
static void rd_socket_tune(int fd)
{
    int on = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on);
#ifdef SO_NOSIGPIPE
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof on);
#endif
}

/* poll() de um descritor só, repetindo em EINTR com o tempo que sobrou.
 * Devolve >0 pronto, 0 timeout, <0 erro. */
static int rd_poll_one(int fd, short events, uint32_t timeout_ms, short *revents)
{
    struct pollfd p = { .fd = fd, .events = events, .revents = 0 };
    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);
    uint32_t left = timeout_ms;
    for (;;) {
        int wait = left > (uint32_t)INT_MAX ? INT_MAX : (int)left;
        int n = poll(&p, 1, wait);
        if (n >= 0) {
            if (revents != NULL) {
                *revents = p.revents;
            }
            return n;
        }
        if (errno != EINTR) {
            return -1;
        }
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        uint64_t spent = (uint64_t)(now.tv_sec - start.tv_sec) * 1000u +
                         (uint64_t)((now.tv_nsec - start.tv_nsec) / 1000000L);
        if (spent >= timeout_ms) {
            return 0;
        }
        left = timeout_ms - (uint32_t)spent;
    }
}

rd_err rd_net_init(void)
{
    return RD_OK;   /* POSIX não precisa de inicialização (o Windows precisa do WSAStartup) */
}

void rd_net_cleanup(void)
{
}

rd_err rd_net_listen(uint16_t port, rd_socket **out)
{
    if (out == NULL) {
        return RD_ERR_INVALID_ARG;
    }
    *out = NULL;

    int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (fd < 0) {
        return RD_ERR_PLATFORM;
    }
    rd_set_cloexec(fd);
    /* SO_REUSEADDR no Linux só permite reusar a porta enquanto conexões antigas
     * estão em TIME_WAIT (reiniciar o servidor logo após parar). Diferente do
     * Windows, ele NÃO deixa outro processo escutar na mesma porta ao mesmo
     * tempo, então não é o risco que o SO_EXCLUSIVEADDRUSE evita lá. */
    int on = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_ANY);

    if (bind(fd, (struct sockaddr *)&addr, sizeof addr) != 0) {
        int e = errno;
        close(fd);
        return (e == EADDRINUSE || e == EACCES) ? RD_ERR_BUSY : RD_ERR_PLATFORM;
    }
    /* SOMAXCONN: fila grande de conexões ainda não aceitas. No servidor vários
     * PCs podem chegar no mesmo instante (ex.: todos reconectando depois de
     * uma queda); com fila pequena o kernel recusaria parte deles. */
    if (listen(fd, SOMAXCONN) != 0) {
        close(fd);
        return RD_ERR_PLATFORM;
    }
    *out = rd_socket_wrap(fd);
    return *out ? RD_OK : RD_ERR_NO_MEMORY;
}

rd_err rd_net_accept(rd_socket *listener, uint32_t timeout_ms, rd_socket **out,
                     char peer[RD_NET_ADDR_MAX])
{
    if (listener == NULL || out == NULL) {
        return RD_ERR_INVALID_ARG;
    }
    *out = NULL;

    int n = rd_poll_one(listener->fd, POLLIN, timeout_ms, NULL);
    if (n == 0) {
        return RD_ERR_TIMEOUT;
    }
    if (n < 0) {
        return RD_ERR_PLATFORM;
    }

    struct sockaddr_storage ss;
    socklen_t ss_len = sizeof ss;
    int c;
    do {
        c = accept(listener->fd, (struct sockaddr *)&ss, &ss_len);
    } while (c < 0 && errno == EINTR);
    if (c < 0) {
        /* O cliente pode ter desistido entre o poll e o accept: para quem
         * chama isso é igual a "ninguém conectou ainda". */
        return (errno == EAGAIN || errno == EWOULDBLOCK || errno == ECONNABORTED)
                   ? RD_ERR_TIMEOUT : RD_ERR_PLATFORM;
    }
    rd_set_cloexec(c);
    rd_socket_tune(c);

    if (peer != NULL) {
        peer[0] = '\0';
        getnameinfo((struct sockaddr *)&ss, ss_len, peer, RD_NET_ADDR_MAX, NULL, 0, NI_NUMERICHOST);
    }
    *out = rd_socket_wrap(c);
    return *out ? RD_OK : RD_ERR_NO_MEMORY;
}

static rd_err rd_connect_one(const struct addrinfo *ai, uint32_t timeout_ms, int *out)
{
    int fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (fd < 0) {
        return RD_ERR_PLATFORM;
    }
    rd_set_cloexec(fd);
    rd_set_nonblocking(fd, true);

    rd_err result = RD_ERR_PLATFORM;
    if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) {
        result = RD_OK;
    } else if (errno == EINPROGRESS || errno == EINTR) {
        short rev = 0;
        int n = rd_poll_one(fd, POLLOUT, timeout_ms, &rev);
        if (n == 0) {
            result = RD_ERR_TIMEOUT;
        } else if (n > 0) {
            /* No Linux o poll marca "gravável" também quando a conexão FALHOU;
             * o resultado verdadeiro está sempre em SO_ERROR. */
            int so_err = 0;
            socklen_t so_len = sizeof so_err;
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len);
            if (so_err == 0) {
                result = RD_OK;
            } else if (so_err == ECONNREFUSED) {
                result = RD_ERR_NOT_FOUND;
            } else if (so_err == EHOSTUNREACH || so_err == ENETUNREACH || so_err == ETIMEDOUT) {
                result = RD_ERR_TIMEOUT;
            }
        }
    } else if (errno == ECONNREFUSED) {
        result = RD_ERR_NOT_FOUND;   /* 127.0.0.1 pode recusar na hora */
    } else if (errno == EHOSTUNREACH || errno == ENETUNREACH) {
        result = RD_ERR_TIMEOUT;
    }

    if (result != RD_OK) {
        close(fd);
        return result;
    }
    rd_set_nonblocking(fd, false);
    *out = fd;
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
        return RD_ERR_INVALID_ARG;
    }

    rd_err result = RD_ERR_PLATFORM;
    int fd = -1;
    for (const struct addrinfo *ai = list; ai != NULL; ai = ai->ai_next) {
        result = rd_connect_one(ai, timeout_ms, &fd);
        if (result == RD_OK) {
            break;
        }
    }
    freeaddrinfo(list);
    if (result != RD_OK) {
        return result;
    }
    rd_socket_tune(fd);
    *out = rd_socket_wrap(fd);
    return *out ? RD_OK : RD_ERR_NO_MEMORY;
}

rd_err rd_net_send_all(rd_socket *s, const void *buf, size_t len)
{
    const char *p = buf;
    while (len > 0) {
        ssize_t n = send(s->fd, p, len, RD_SEND_FLAGS);
        if (n < 0 && errno == EINTR) {
            continue;
        }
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
        ssize_t n = recv(s->fd, p, len, 0);
        if (n == 0) {
            return RD_ERR_CLOSED;
        }
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            /* SO_RCVTIMEO esgotado aparece como EAGAIN no POSIX. */
            return (errno == EAGAIN || errno == EWOULDBLOCK) ? RD_ERR_TIMEOUT : RD_ERR_CLOSED;
        }
        p += n;
        len -= (size_t)n;
    }
    return RD_OK;
}

rd_err rd_net_set_recv_timeout(rd_socket *s, uint32_t timeout_ms)
{
    struct timeval tv = { .tv_sec = (time_t)(timeout_ms / 1000u),
                          .tv_usec = (suseconds_t)(timeout_ms % 1000u) * 1000 };
    return setsockopt(s->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) == 0 ? RD_OK
                                                                            : RD_ERR_PLATFORM;
}

rd_err rd_net_set_nonblocking(rd_socket *s, bool on)
{
    if (s == NULL) {
        return RD_ERR_INVALID_ARG;
    }
    return rd_set_nonblocking(s->fd, on) == 0 ? RD_OK : RD_ERR_PLATFORM;
}

rd_err rd_net_send_some(rd_socket *s, const void *buf, size_t len, size_t *sent)
{
    *sent = 0;
    ssize_t n;
    do {
        n = send(s->fd, buf, len, RD_SEND_FLAGS);
    } while (n < 0 && errno == EINTR);
    if (n > 0) {
        *sent = (size_t)n;
        return RD_OK;
    }
    return (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) ? RD_ERR_WOULD_BLOCK : RD_ERR_CLOSED;
}

rd_err rd_net_recv_some(rd_socket *s, void *buf, size_t len, size_t *got)
{
    *got = 0;
    ssize_t n;
    do {
        n = recv(s->fd, buf, len, 0);
    } while (n < 0 && errno == EINTR);
    if (n > 0) {
        *got = (size_t)n;
        return RD_OK;
    }
    return (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) ? RD_ERR_WOULD_BLOCK : RD_ERR_CLOSED;
}

rd_err rd_net_wait(rd_socket *s, bool want_write, uint32_t timeout_ms)
{
    /* POLLERR/POLLHUP voltam sempre (não precisam ser pedidos): conexão caída
     * ou shutdown() de outra thread acordam a espera, como no Windows. */
    int n = rd_poll_one(s->fd, want_write ? POLLOUT : POLLIN, timeout_ms, NULL);
    if (n == 0) {
        return RD_ERR_TIMEOUT;
    }
    return n > 0 ? RD_OK : RD_ERR_PLATFORM;
}

void rd_net_shutdown(rd_socket *s)
{
    if (s != NULL) {
        shutdown(s->fd, SHUT_RDWR);
    }
}

void rd_net_close(rd_socket **s)
{
    if (s != NULL && *s != NULL) {
        close((*s)->fd);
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

    /* getifaddrs lista as placas de rede de verdade; o truque do Windows
     * (resolver o próprio hostname) no Linux costuma devolver só 127.0.1.1. */
    struct ifaddrs *list = NULL;
    if (getifaddrs(&list) != 0) {
        return RD_ERR_PLATFORM;
    }
    size_t used = 0;
    for (const struct ifaddrs *ifa = list; ifa != NULL; ifa = ifa->ifa_next) {
        if (ifa->ifa_addr == NULL || ifa->ifa_addr->sa_family != AF_INET) {
            continue;
        }
        char ip[RD_NET_ADDR_MAX];
        if (getnameinfo(ifa->ifa_addr, sizeof(struct sockaddr_in), ip, sizeof ip, NULL, 0,
                        NI_NUMERICHOST) != 0 || strncmp(ip, "127.", 4) == 0) {
            continue;
        }
        int n = snprintf(buf + used, cap - used, "%s%s", used ? ", " : "", ip);
        if (n < 0 || (size_t)n >= cap - used) {
            break;
        }
        used += (size_t)n;
    }
    freeifaddrs(list);
    return RD_OK;
}
