/*
 * Ajustes do RDesk sobre a configuração padrão do mbedTLS 3.6
 * (include/mbedtls/mbedtls_config.h fica intocado; isto é aplicado por cima
 * via MBEDTLS_USER_CONFIG_FILE, o que facilita atualizar a biblioteca).
 */

/* Thread safety: host e viewer rodam TLS em threads diferentes do MESMO
 * processo, e o núcleo PSA do mbedTLS tem estado global (slots de chave,
 * RNG). Sem isto haveria data race. A implementação dos mutexes é nossa
 * (ALT), feita sobre rd_mutex em src/crypto/crypto.c. */
#define MBEDTLS_THREADING_C
#define MBEDTLS_THREADING_ALT

/* Não usamos retomada de sessão: cada conexão faz handshake completo e
 * prova a identidade de novo. Menos estado guardado, menos superfície. */
#undef MBEDTLS_SSL_SESSION_TICKETS
