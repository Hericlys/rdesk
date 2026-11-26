#ifndef RDESK_TRAY_H
#define RDESK_TRAY_H

/*
 * Ícone do RDesk na área de notificação (bandeja, perto do relógio).
 *
 * Só a thread da UI usa este módulo. Os eventos do ícone (clique, menu)
 * chegam à janela dona como a mensagem `callback_msg` (NOTIFYICON_VERSION_4:
 * LOWORD(lParam) = evento, wParam = posição do clique).
 */

#include <stdbool.h>
#include <windows.h>

bool tray_init(HWND owner, UINT callback_msg);
void tray_destroy(void);

/* O Explorer reiniciou (mensagem "TaskbarCreated"): o ícone some e precisa
 * ser adicionado de novo. */
void tray_readd(void);

/* Ícone vermelho + dica "sendo controlado" durante a sessão; azul fora dela. */
void tray_set_session(bool active, const wchar_t *tooltip);

/* Notificação do Windows (balão/toast) saindo do ícone. */
void tray_notify(const wchar_t *title, const wchar_t *text, bool warning);

/* Ícone do app (desenhado em tempo de execução) para a janela: big = barra de tarefas/Alt+Tab. */
HICON tray_app_icon(bool big);

#endif /* RDESK_TRAY_H */
