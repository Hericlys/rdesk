/*
 * Arquivos de configuração no Linux: mesma interface de fs_win32.c.
 *
 * Todo arquivo é criado com permissão 0600 (só o dono lê e escreve) e a
 * pasta de dados com 0700. No Linux essa permissão é a proteção principal da
 * chave privada (ver secret_posix.c), então ela vale desde a criação do
 * arquivo: criar com a permissão padrão e trocar depois deixaria uma janela
 * em que outro usuário conseguiria abrir o arquivo.
 */

#define _POSIX_C_SOURCE 200809L

#include "rd/platform/fs.h"

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

rd_err rd_fs_app_dir(char *buf, size_t cap)
{
    if (buf == NULL || cap == 0) {
        return RD_ERR_INVALID_ARG;
    }
    /* Padrão XDG: $XDG_DATA_HOME/rdesk, ou ~/.local/share/rdesk. */
    const char *xdg = getenv("XDG_DATA_HOME");
    const char *home = getenv("HOME");
    int n;
    if (xdg != NULL && xdg[0] == '/') {
        n = snprintf(buf, cap, "%s/rdesk", xdg);
    } else if (home != NULL && home[0] == '/') {
        n = snprintf(buf, cap, "%s/.local/share/rdesk", home);
    } else {
        return RD_ERR_PLATFORM;
    }
    if (n < 0 || (size_t)n >= cap) {
        return RD_ERR_OVERFLOW;
    }
    if (mkdir(buf, 0700) != 0 && errno != EEXIST) {
        return RD_ERR_PLATFORM;   /* ex.: ~/.local/share não existe */
    }
    return RD_OK;
}

rd_err rd_fs_read_file(const char *path, size_t max_len, uint8_t **data, size_t *len)
{
    if (path == NULL || data == NULL || len == NULL) {
        return RD_ERR_INVALID_ARG;
    }
    *data = NULL;
    *len = 0;

    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return errno == ENOENT ? RD_ERR_NOT_FOUND : RD_ERR_PLATFORM;
    }
    rd_err err = RD_OK;
    struct stat st;
    uint8_t *buf = NULL;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        err = RD_ERR_PLATFORM;
    } else if ((unsigned long long)st.st_size > max_len) {
        err = RD_ERR_OVERFLOW;   /* limite: não lê um arquivo gigante plantado ali */
    } else {
        size_t want = (size_t)st.st_size, got = 0;
        buf = malloc(want ? want : 1u);
        if (buf == NULL) {
            err = RD_ERR_NO_MEMORY;
        }
        while (err == RD_OK && got < want) {
            ssize_t r = read(fd, buf + got, want - got);
            if (r < 0 && errno == EINTR) {
                continue;
            }
            if (r <= 0) {
                err = RD_ERR_PLATFORM;   /* erro ou arquivo encolheu no meio */
            } else {
                got += (size_t)r;
            }
        }
        if (err == RD_OK) {
            *data = buf;
            *len = want;
            buf = NULL;   /* posse transferida ao chamador */
        }
    }
    free(buf);
    close(fd);
    return err;
}

static bool rd_write_all(int fd, const uint8_t *p, size_t len)
{
    while (len > 0) {
        ssize_t w = write(fd, p, len);
        if (w < 0 && errno == EINTR) {
            continue;
        }
        if (w <= 0) {
            return false;
        }
        p += w;
        len -= (size_t)w;
    }
    return true;
}

rd_err rd_fs_write_file(const char *path, const void *data, size_t len)
{
    if (path == NULL || (data == NULL && len > 0)) {
        return RD_ERR_INVALID_ARG;
    }
    char tmp[RD_PATH_MAX + 8];
    int n = snprintf(tmp, sizeof tmp, "%s.tmp", path);
    if (n < 0 || (size_t)n >= sizeof tmp) {
        return RD_ERR_INVALID_ARG;
    }
    unlink(tmp);   /* sobra de uma gravação interrompida */
    /* O_EXCL: falha se alguém criou o .tmp entre o unlink e aqui (ex.: um link
     * simbólico apontando para outro arquivo). Assim nunca escrevemos através
     * de um link plantado por outro usuário. */
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) {
        return RD_ERR_PLATFORM;
    }
    bool ok = len == 0 || rd_write_all(fd, data, len);
    ok = ok && fsync(fd) == 0;   /* dados no disco ANTES do rename */
    ok = (close(fd) == 0) && ok;
    if (!ok || rename(tmp, path) != 0) {   /* rename é atômico no POSIX */
        unlink(tmp);
        return RD_ERR_PLATFORM;
    }
    return RD_OK;
}

rd_err rd_fs_remove(const char *path)
{
    if (path == NULL) {
        return RD_ERR_INVALID_ARG;
    }
    if (unlink(path) != 0 && errno != ENOENT) {
        return RD_ERR_PLATFORM;
    }
    return RD_OK;
}
