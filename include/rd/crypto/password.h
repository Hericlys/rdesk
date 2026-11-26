#ifndef RD_CRYPTO_PASSWORD_H
#define RD_CRYPTO_PASSWORD_H

/*
 * Senha do acesso não supervisionado.
 *
 * A senha NUNCA é guardada: guardamos só um hash PBKDF2-HMAC-SHA256 com sal
 * aleatório e 600.000 iterações (recomendação OWASP). Por quê:
 *   - sal aleatório: duas instalações com a mesma senha têm hashes diferentes
 *     (tabelas pré-calculadas não servem);
 *   - muitas iterações: cada tentativa custa ~0,5 s de CPU, o que torna
 *     adivinhar por força bruta impraticável mesmo se o arquivo vazar.
 * Por cima disso, o arquivo ainda é cifrado pela DPAPI (só este usuário do
 * Windows nesta máquina abre).
 *
 * Por que PBKDF2 e não Argon2id (citado no rascunho da arquitetura)? O
 * PBKDF2 já vem no mbedTLS que usamos; Argon2 exigiria outra biblioteca.
 * Com 600k iterações e o bloqueio por tentativas no host, é suficiente aqui.
 */

#include <stdbool.h>
#include <stdint.h>

#include "rd/base/err.h"

enum {
    RD_PW_SALT_SIZE = 16,
    RD_PW_HASH_SIZE = 32,
    RD_PW_ITERATIONS = 600000,
    RD_PW_MIN_LEN = 8          /* bytes; a UI também exige */
};

typedef struct rd_password_record {
    uint32_t iterations;
    uint8_t salt[RD_PW_SALT_SIZE];
    uint8_t hash[RD_PW_HASH_SIZE];
} rd_password_record;

/* Gera sal novo e calcula o hash. iterations: RD_PW_ITERATIONS em produção
 * (os testes usam menos para rodar rápido). */
rd_err rd_password_record_make(const char *password, uint32_t iterations, rd_password_record *out);

/* true se a senha confere. Comparação em tempo constante (não vaza, pelo
 * tempo de resposta, quantos bytes do hash bateram). */
bool rd_password_verify(const rd_password_record *rec, const char *password);

/* Configuração persistida (DPAPI). RD_ERR_NOT_FOUND = nunca configurado. */
rd_err rd_unattended_save(const char *path, bool enabled, const rd_password_record *rec);
rd_err rd_unattended_load(const char *path, bool *enabled, rd_password_record *rec);

#endif /* RD_CRYPTO_PASSWORD_H */
