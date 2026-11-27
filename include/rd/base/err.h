#ifndef RD_BASE_ERR_H
#define RD_BASE_ERR_H

/*
 * Códigos de erro do projeto.
 *
 * Toda função que pode falhar retorna rd_err; resultados vão por parâmetro de
 * saída. Motivo: o erro fica no tipo de retorno (difícil de ignorar sem querer)
 * e não depende de estado global como errno, que é por-thread e frágil.
 * RD_OK vale 0 para permitir `if (err != RD_OK)` de forma uniforme.
 */
typedef enum rd_err {
    RD_OK = 0,
    RD_ERR_INVALID_ARG,   /* argumento nulo, zero ou fora do contrato */
    RD_ERR_NO_MEMORY,     /* alocação falhou ou capacidade da arena esgotada */
    RD_ERR_OVERFLOW,      /* aritmética de tamanho estouraria size_t */
    RD_ERR_FULL,          /* estrutura cheia (ex.: ring buffer) */
    RD_ERR_EMPTY,         /* estrutura vazia */
    RD_ERR_TRUNCATED,     /* leitura além do fim do buffer */
    RD_ERR_PLATFORM,      /* falha de API do sistema operacional */
    RD_ERR_CLOSED,        /* conexão encerrada pelo outro lado */
    RD_ERR_PROTOCOL,      /* mensagem malformada ou inesperada */
    RD_ERR_TIMEOUT,       /* operação excedeu o tempo limite */
    RD_ERR_DENIED,        /* acesso recusado (ex.: usuário negou a conexão) */
    RD_ERR_BUSY,          /* recurso ocupado (ex.: já existe uma sessão) */
    RD_ERR_WOULD_BLOCK,   /* operação não bloqueante precisa esperar o socket */
    RD_ERR_NOT_FOUND,     /* arquivo/registro inexistente */
    RD_ERR_CRYPTO,        /* falha de TLS/criptografia (handshake, chave inválida...) */
    RD_ERR_UNTRUSTED,     /* identidade do outro lado não foi confirmada pelo usuário */
    RD_ERR_UNREACHABLE,   /* o outro PC não respondeu à conexão (firewall, IP errado, desligado) */
    RD_ERR_AUTH,          /* senha do acesso não supervisionado incorreta */
    RD_ERR_LOCKED,        /* muitas senhas erradas: bloqueado temporariamente */
    RD_ERR_OFFLINE,       /* o PC de destino não está conectado ao servidor */
    RD_ERR_COUNT_         /* sentinela: manter por último */
} rd_err;

/* Texto estático e imutável; nunca liberar o ponteiro retornado. */
const char *rd_err_str(rd_err err);

#endif /* RD_BASE_ERR_H */
