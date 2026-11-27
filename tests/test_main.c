#include <stdio.h>
#include <string.h>

#include "rd_test.h"

#include "rd/crypto/crypto.h"
#include "rd/platform/net.h"

#ifdef _WIN32
#include <windows.h>
#endif

typedef const rd_test_case *(*rd_suite_fn)(size_t *count);

typedef struct rd_suite {
    const char *name;
    rd_suite_fn get;
} rd_suite;

static const rd_suite SUITES[] = {
    { "bytes", rd_tests_bytes },
    { "arena", rd_tests_arena },
    { "ring",  rd_tests_ring  },
    { "misc",  rd_tests_misc  },
    { "proto", rd_tests_proto },
    { "tiles", rd_tests_tiles },
    { "trust", rd_tests_trust },
    { "color", rd_tests_color },
    { "recent", rd_tests_recent },
    { "relay", rd_tests_relay },
    { "crypto", rd_tests_crypto },
    { "server", rd_tests_server },
#ifdef _WIN32
    { "video",   rd_tests_video   },
    { "session", rd_tests_session },
#endif
};

/* Uso: rd_core_tests [suite]. Sem argumento, roda todas. O CTest registra
 * uma entrada por suite, então uma falha aponta direto o módulo. */
int main(int argc, char **argv)
{
#ifdef _WIN32
    /* Mesmo modo de DPI do rdesk.exe (manifesto): captura em resolução real. */
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
#endif
    /* Inicialização global uma vez por processo (como a app faz no WinMain). */
    if (rd_net_init() != RD_OK || rd_crypto_init() != RD_OK) {
        fprintf(stderr, "falha ao inicializar rede/cripto\n");
        return 2;
    }
    const char *only = argc > 1 ? argv[1] : NULL;
    int failed_tests = 0;
    int total = 0;

    for (size_t s = 0; s < sizeof SUITES / sizeof SUITES[0]; s++) {
        if (only != NULL && strcmp(only, SUITES[s].name) != 0) {
            continue;
        }
        size_t count = 0;
        const rd_test_case *cases = SUITES[s].get(&count);
        for (size_t i = 0; i < count; i++) {
            rd_test_ctx ctx = { .failures = 0 };
            cases[i].fn(&ctx);
            total++;
            printf("[%s] %s.%s\n", ctx.failures ? "FAIL" : " ok ", SUITES[s].name, cases[i].name);
            if (ctx.failures) {
                failed_tests++;
            }
        }
    }

    rd_crypto_cleanup();
    rd_net_cleanup();
    if (total == 0) {
        fprintf(stderr, "nenhum teste encontrado para '%s'\n", only ? only : "");
        return 2;
    }
    printf("\n%d/%d testes passaram\n", total - failed_tests, total);
    return failed_tests == 0 ? 0 : 1;
}
