#include "rd/platform/input.h"

#include <windows.h>

rd_err rd_input_mouse(const rd_msg_mouse *m, uint32_t screen_w, uint32_t screen_h)
{
    if (m == NULL || screen_w < 2 || screen_h < 2) {
        return RD_ERR_INVALID_ARG;
    }
    /* Coordenadas absolutas no SendInput vão de 0 a 65535 na tela principal,
     * independente da resolução: convertemos pixel -> escala normalizada. */
    uint32_t x = m->x < screen_w ? m->x : screen_w - 1;
    uint32_t y = m->y < screen_h ? m->y : screen_h - 1;

    INPUT in;
    ZeroMemory(&in, sizeof in);
    in.type = INPUT_MOUSE;
    in.mi.dx = (LONG)((x * 65535u) / (screen_w - 1));
    in.mi.dy = (LONG)((y * 65535u) / (screen_h - 1));
    in.mi.dwFlags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE;

    /* Clique e movimento num único INPUT: o clique acontece exatamente na posição enviada. */
    switch ((rd_mouse_action)m->action) {
    case RD_MOUSE_MOVE: break;
    case RD_MOUSE_LEFT_DOWN: in.mi.dwFlags |= MOUSEEVENTF_LEFTDOWN; break;
    case RD_MOUSE_LEFT_UP: in.mi.dwFlags |= MOUSEEVENTF_LEFTUP; break;
    case RD_MOUSE_RIGHT_DOWN: in.mi.dwFlags |= MOUSEEVENTF_RIGHTDOWN; break;
    case RD_MOUSE_RIGHT_UP: in.mi.dwFlags |= MOUSEEVENTF_RIGHTUP; break;
    case RD_MOUSE_MIDDLE_DOWN: in.mi.dwFlags |= MOUSEEVENTF_MIDDLEDOWN; break;
    case RD_MOUSE_MIDDLE_UP: in.mi.dwFlags |= MOUSEEVENTF_MIDDLEUP; break;
    case RD_MOUSE_WHEEL:
        in.mi.dwFlags |= MOUSEEVENTF_WHEEL;
        in.mi.mouseData = (DWORD)(LONG)m->wheel;   /* DWORD carrega um valor com sinal */
        break;
    case RD_MOUSE_ACTION_COUNT_:
    default:
        return RD_ERR_INVALID_ARG;
    }
    return SendInput(1, &in, sizeof in) == 1 ? RD_OK : RD_ERR_PLATFORM;
}

rd_err rd_input_key(const rd_msg_key *k)
{
    if (k == NULL) {
        return RD_ERR_INVALID_ARG;
    }
    INPUT in;
    ZeroMemory(&in, sizeof in);
    in.type = INPUT_KEYBOARD;

    /* Preferimos scan code: representa a TECLA FÍSICA, então o layout
     * (ABNT2, US...) configurado no host decide o caractere, como num teclado
     * plugado nele. Sem scan code, caímos para o virtual key. */
    if (k->scan != 0) {
        in.ki.wScan = k->scan;
        in.ki.dwFlags = KEYEVENTF_SCANCODE;
    } else {
        in.ki.wVk = k->vk;
    }
    if (k->flags & RD_KEY_FLAG_EXTENDED) {
        in.ki.dwFlags |= KEYEVENTF_EXTENDEDKEY;   /* setas, Insert, Ctrl/Alt direitos... */
    }
    if (!(k->flags & RD_KEY_FLAG_DOWN)) {
        in.ki.dwFlags |= KEYEVENTF_KEYUP;
    }
    return SendInput(1, &in, sizeof in) == 1 ? RD_OK : RD_ERR_PLATFORM;
}
