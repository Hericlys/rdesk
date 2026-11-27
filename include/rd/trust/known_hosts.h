#ifndef RD_TRUST_KNOWN_HOSTS_H
#define RD_TRUST_KNOWN_HOSTS_H

/*
 * Identidade e confiança (C puro, sem I/O: quem lê/grava o arquivo é a app).
 *
 * Cada instalação do RDesk tem um par de chaves. A "impressão digital" é o
 * SHA-256 da chave pública (32 bytes) e o ID mostrado na tela é derivado dela.
 * Como só quem tem a chave privada consegue completar o handshake TLS com
 * aquela chave pública, o ID não pode ser falsificado.
 *
 * TOFU ("trust on first use"): na primeira conexão o usuário confere o ID
 * com o que aparece na tela do outro PC e confirma; daí em diante o viewer
 * lembra dele. Se o MESMO endereço aparecer com OUTRA chave, é sinal de
 * reinstalação ou de ataque (alguém se passando pelo PC) e o usuário é avisado.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "rd/base/err.h"

enum {
    RD_FP_SIZE = 32,            /* SHA-256 */
    RD_ID_STR_SIZE = 20,        /* "XXXX-XXXX-XXXX-XXXX" + '\0' */
    RD_KH_ADDR_MAX = 64,
    RD_KH_MAX_ENTRIES = 4096,   /* teto: arquivo adulterado não consome memória sem fim */
    RD_KH_MAX_FILE = 512 * 1024
};

/*
 * ID legível: 80 bits da impressão digital em base32 sem caracteres ambíguos
 * (sem I, L, O, U), em 4 grupos de 4. 80 bits bastam para conferência visual;
 * a verificação interna usa sempre os 32 bytes completos.
 */
void rd_fp_to_id(const uint8_t fp[RD_FP_SIZE], char out[RD_ID_STR_SIZE]);

/*
 * Interpreta um ID digitado pelo usuário e devolve a forma canônica
 * ("XXXX-XXXX-XXXX-XXXX"). Tolerante como o Base32 de Crockford manda:
 * minúsculas viram maiúsculas, espaços/hífens são ignorados, O vira 0 e
 * I/L viram 1 (ninguém precisa saber quais letras não existem no ID).
 * false = não é um ID (ex.: é um IP ou nome de PC).
 */
bool rd_id_normalize(const char *in, char out[RD_ID_STR_SIZE]);

typedef enum rd_trust_state {
    RD_TRUST_KNOWN,     /* chave já confirmada antes */
    RD_TRUST_NEW,       /* nunca vista: pedir confirmação do ID */
    RD_TRUST_CHANGED    /* este endereço tinha OUTRA chave: alerta */
} rd_trust_state;

typedef struct rd_known_hosts rd_known_hosts;

/* Posse: o chamador libera com rd_known_hosts_destroy(). */
rd_err rd_known_hosts_create(rd_known_hosts **out);
void   rd_known_hosts_destroy(rd_known_hosts **kh);

/* Carrega o texto do arquivo. Linhas malformadas são ignoradas (o arquivo é
 * editável à mão; uma linha ruim não deve apagar as outras). */
rd_err rd_known_hosts_parse(rd_known_hosts *kh, const char *text, size_t len);

/* Posse: *out é do chamador (free()). Texto termina em '\0' (não contado em *len). */
rd_err rd_known_hosts_serialize(const rd_known_hosts *kh, char **out, size_t *len);

rd_trust_state rd_known_hosts_check(const rd_known_hosts *kh, const char *addr,
                                    const uint8_t fp[RD_FP_SIZE]);

/* Marca fp como confiável no endereço addr (substitui a chave antiga desse
 * endereço, se houver). addr: ASCII imprimível sem espaços, < RD_KH_ADDR_MAX. */
rd_err rd_known_hosts_trust(rd_known_hosts *kh, const char *addr, const uint8_t fp[RD_FP_SIZE]);

size_t rd_known_hosts_count(const rd_known_hosts *kh);

#endif /* RD_TRUST_KNOWN_HOSTS_H */
