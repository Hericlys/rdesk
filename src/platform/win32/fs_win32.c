#include "rd/platform/fs.h"

#include <limits.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>

static bool rd_to_wide(const char *s, wchar_t *out, int cap)
{
    return MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, out, cap) > 0;
}

rd_err rd_fs_app_dir(char *buf, size_t cap)
{
    if (buf == NULL || cap == 0 || cap > INT_MAX) {
        return RD_ERR_INVALID_ARG;
    }
    wchar_t dir[RD_PATH_MAX];
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", dir, RD_PATH_MAX);
    if (n == 0 || n >= RD_PATH_MAX - 8) {
        return RD_ERR_PLATFORM;
    }
    wcscat(dir, L"\\RDesk");
    if (!CreateDirectoryW(dir, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) {
        return RD_ERR_PLATFORM;
    }
    return WideCharToMultiByte(CP_UTF8, 0, dir, -1, buf, (int)cap, NULL, NULL) > 0
               ? RD_OK : RD_ERR_OVERFLOW;
}

rd_err rd_fs_read_file(const char *path, size_t max_len, uint8_t **data, size_t *len)
{
    if (path == NULL || data == NULL || len == NULL) {
        return RD_ERR_INVALID_ARG;
    }
    *data = NULL;
    *len = 0;
    wchar_t wpath[RD_PATH_MAX];
    if (!rd_to_wide(path, wpath, RD_PATH_MAX)) {
        return RD_ERR_INVALID_ARG;
    }
    HANDLE f = CreateFileW(wpath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        return (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) ? RD_ERR_NOT_FOUND
                                                                         : RD_ERR_PLATFORM;
    }
    rd_err err = RD_OK;
    LARGE_INTEGER size;
    uint8_t *buf = NULL;
    if (!GetFileSizeEx(f, &size) || size.QuadPart < 0) {
        err = RD_ERR_PLATFORM;
    } else if ((unsigned long long)size.QuadPart > max_len) {
        err = RD_ERR_OVERFLOW;   /* limite: não lê um arquivo gigante plantado ali */
    } else {
        DWORD want = (DWORD)size.QuadPart, got = 0;
        buf = malloc(want ? want : 1u);
        if (buf == NULL) {
            err = RD_ERR_NO_MEMORY;
        } else if (want && (!ReadFile(f, buf, want, &got, NULL) || got != want)) {
            err = RD_ERR_PLATFORM;
        } else {
            *data = buf;
            *len = want;
            buf = NULL;   /* posse transferida ao chamador */
        }
    }
    free(buf);
    CloseHandle(f);
    return err;
}

rd_err rd_fs_write_file(const char *path, const void *data, size_t len)
{
    if (path == NULL || (data == NULL && len > 0) || len > 0x7FFFFFFFu) {
        return RD_ERR_INVALID_ARG;
    }
    wchar_t wpath[RD_PATH_MAX], wtmp[RD_PATH_MAX + 8];
    if (!rd_to_wide(path, wpath, RD_PATH_MAX)) {
        return RD_ERR_INVALID_ARG;
    }
    swprintf(wtmp, sizeof wtmp / sizeof wtmp[0], L"%ls.tmp", wpath);

    HANDLE f = CreateFileW(wtmp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) {
        return RD_ERR_PLATFORM;
    }
    DWORD put = 0;
    BOOL ok = (len == 0 || WriteFile(f, data, (DWORD)len, &put, NULL)) && put == (DWORD)len;
    ok = ok && FlushFileBuffers(f);   /* dados no disco ANTES do rename */
    CloseHandle(f);
    if (!ok || !MoveFileExW(wtmp, wpath, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(wtmp);
        return RD_ERR_PLATFORM;
    }
    return RD_OK;
}

rd_err rd_fs_remove(const char *path)
{
    wchar_t wpath[RD_PATH_MAX];
    if (path == NULL || !rd_to_wide(path, wpath, RD_PATH_MAX)) {
        return RD_ERR_INVALID_ARG;
    }
    if (!DeleteFileW(wpath) && GetLastError() != ERROR_FILE_NOT_FOUND) {
        return RD_ERR_PLATFORM;
    }
    return RD_OK;
}
