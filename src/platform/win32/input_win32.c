#include "rd/platform/input.h"

#include <windows.h>

/* Pixel do desktop virtual -> escala 0..65535 do SendInput (com arredondamento). */
static LONG rd_to_absolute(int64_t px, int64_t origin, int64_t size)
{
    return (LONG)(((px - origin) * 65535 + (size - 1) / 2) / (size - 1));
}

rd_err rd_input_mouse(const rd_msg_mouse *m, const rd_monitor_info *mon)
{
    if (m == NULL || mon == NULL || mon->w < 2 || mon->h < 2) {
        return RD_ERR_INVALID_ARG;
    }
    /*
     * Com várias telas, o "desktop virtual" é o retângulo que contém todas
     * (pode começar em coordenada negativa). MOUSEEVENTF_VIRTUALDESK faz a
     * escala 0..65535 cobrir esse retângulo inteiro, e não só a tela principal:
     * assim um clique na tela 2 cai na tela 2.
     */
    int64_t vx = GetSystemMetrics(SM_XVIRTUALSCREEN), vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
    int64_t vw = GetSystemMetrics(SM_CXVIRTUALSCREEN), vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
    if (vw < 2 || vh < 2) {
        return RD_ERR_PLATFORM;
    }
    int64_t px = (int64_t)mon->x + (m->x < mon->w ? m->x : mon->w - 1);
    int64_t py = (int64_t)mon->y + (m->y < mon->h ? m->y : mon->h - 1);

    INPUT in;
    ZeroMemory(&in, sizeof in);
    in.type = INPUT_MOUSE;
    in.mi.dx = rd_to_absolute(px, vx, vw);
    in.mi.dy = rd_to_absolute(py, vy, vh);
    in.mi.dwFlags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK;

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
