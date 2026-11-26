#ifndef RD_PLATFORM_INPUT_H
#define RD_PLATFORM_INPUT_H

/*
 * Injeção de mouse/teclado na sessão interativa (host).
 *
 * Limitação do Windows (UIPI): um processo sem privilégios de administrador
 * não consegue enviar input para janelas elevadas (Gerenciador de Tarefas,
 * prompts do UAC). O serviço do M5 resolve isso.
 */

#include <stdint.h>

#include "rd/base/err.h"
#include "rd/proto/proto.h"

/* (x, y) já em pixels da tela do host; valores fora da tela são limitados. */
rd_err rd_input_mouse(const rd_msg_mouse *m, uint32_t screen_w, uint32_t screen_h);
rd_err rd_input_key(const rd_msg_key *k);

#endif /* RD_PLATFORM_INPUT_H */
