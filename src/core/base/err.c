#include "rd/base/err.h"

/* Tabela com inicializadores designados: a ordem do enum pode mudar sem
 * desalinhar as strings, e o _Static_assert pega um código novo sem texto. */
static const char *const RD_ERR_STRINGS[] = {
    [RD_OK]               = "ok",
    [RD_ERR_INVALID_ARG]  = "invalid argument",
    [RD_ERR_NO_MEMORY]    = "out of memory",
    [RD_ERR_OVERFLOW]     = "size overflow",
    [RD_ERR_FULL]         = "full",
    [RD_ERR_EMPTY]        = "empty",
    [RD_ERR_TRUNCATED]    = "truncated input",
    [RD_ERR_PLATFORM]     = "platform error",
    [RD_ERR_CLOSED]       = "connection closed",
    [RD_ERR_PROTOCOL]     = "protocol error",
    [RD_ERR_TIMEOUT]      = "timed out",
    [RD_ERR_DENIED]       = "access denied",
    [RD_ERR_BUSY]         = "busy",
    [RD_ERR_WOULD_BLOCK]  = "would block",
    [RD_ERR_NOT_FOUND]    = "not found",
    [RD_ERR_CRYPTO]       = "crypto/TLS failure",
    [RD_ERR_UNTRUSTED]    = "peer identity not trusted",
    [RD_ERR_UNREACHABLE]  = "host unreachable",
    [RD_ERR_AUTH]         = "wrong password",
    [RD_ERR_LOCKED]       = "locked out (too many attempts)",
    [RD_ERR_OFFLINE]      = "peer offline",
};

_Static_assert(sizeof RD_ERR_STRINGS / sizeof RD_ERR_STRINGS[0] == RD_ERR_COUNT_,
               "every rd_err needs a string in RD_ERR_STRINGS");

const char *rd_err_str(rd_err err)
{
    /* Converte para unsigned: um valor negativo vira enorme e cai no "unknown". */
    if ((unsigned)err >= (unsigned)RD_ERR_COUNT_) {
        return "unknown error";
    }
    return RD_ERR_STRINGS[err];
}
