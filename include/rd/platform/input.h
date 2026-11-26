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

/* (x, y) em pixels RELATIVOS à tela `mon` (a que está sendo transmitida);
 * valores fora dela são limitados à borda. */
rd_err rd_input_mouse(const rd_msg_mouse *m, const rd_monitor_info *mon);
rd_err rd_input_key(const rd_msg_key *k);

#endif /* RD_PLATFORM_INPUT_H */
