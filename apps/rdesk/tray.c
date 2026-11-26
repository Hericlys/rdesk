#include "tray.h"

#include <shellapi.h>
#include <wchar.h>

enum { TRAY_ICON_ID = 1 };

/* Estado do módulo: só a thread da UI toca (sem sincronização). */
static struct {
    HWND owner;
    UINT msg;
    bool added;
    bool in_session;
    wchar_t tip[128];
    HICON icon_normal, icon_session;   /* tamanho da bandeja (pequeno) */
    HICON icon_big;                    /* janela / Alt+Tab */
} g_tray;

/*
 * Desenha o ícone: quadrado arredondado colorido com um "R" branco.
 * Feito em tempo de execução (GDI) para não precisar de arquivo .ico binário
 * no repositório, e para o tamanho bater com o DPI da tela.
 *
 * Um ícone do Windows tem duas partes: a imagem colorida e uma MÁSCARA de 1
 * bit (preto = opaco, branco = transparente). Desenhamos a mesma forma nas duas.
 */
static HICON tray_draw_icon(int size, COLORREF bg)
{
    HDC screen = GetDC(NULL);
    HDC dc = CreateCompatibleDC(screen);
    HBITMAP color = CreateCompatibleBitmap(screen, size, size);
    HBITMAP mask = CreateBitmap(size, size, 1, 1, NULL);
    ReleaseDC(NULL, screen);
    if (dc == NULL || color == NULL || mask == NULL) {
        if (color != NULL) {
            DeleteObject(color);
        }
        if (mask != NULL) {
            DeleteObject(mask);
        }
        if (dc != NULL) {
            DeleteDC(dc);
        }
        return NULL;
    }
    int r = size / 4;   /* raio do canto */
    RECT all = { 0, 0, size, size };

    /* Máscara: tudo transparente, exceto o quadrado arredondado. */
    HGDIOBJ old = SelectObject(dc, mask);
    FillRect(dc, &all, (HBRUSH)GetStockObject(WHITE_BRUSH));
    SelectObject(dc, GetStockObject(BLACK_BRUSH));
    SelectObject(dc, GetStockObject(NULL_PEN));
    RoundRect(dc, 0, 0, size + 1, size + 1, r * 2, r * 2);

    /* Cor: fundo preto onde é transparente (exigência do formato), quadrado
     * colorido e a letra por cima. */
    SelectObject(dc, color);
    FillRect(dc, &all, (HBRUSH)GetStockObject(BLACK_BRUSH));
    HBRUSH brush = CreateSolidBrush(bg);
    SelectObject(dc, brush);
    RoundRect(dc, 0, 0, size + 1, size + 1, r * 2, r * 2);
    HFONT font = CreateFontW(-(size * 3) / 4, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                             OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, ANTIALIASED_QUALITY,
                             DEFAULT_PITCH, L"Segoe UI");
    HGDIOBJ old_font = SelectObject(dc, font);
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, RGB(255, 255, 255));
    DrawTextW(dc, L"R", 1, &all, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    SelectObject(dc, old_font);
    SelectObject(dc, old);
    DeleteObject(font);
    DeleteObject(brush);
    DeleteDC(dc);

    ICONINFO ii = { .fIcon = TRUE, .hbmMask = mask, .hbmColor = color };
    HICON icon = CreateIconIndirect(&ii);   /* copia os bitmaps: podemos apagá-los */
    DeleteObject(color);
    DeleteObject(mask);
    return icon;
}

static void tray_fill(NOTIFYICONDATAW *nid)
{
    ZeroMemory(nid, sizeof *nid);
    nid->cbSize = sizeof *nid;
    nid->hWnd = g_tray.owner;
    nid->uID = TRAY_ICON_ID;
}

static bool tray_add(void)
{
    NOTIFYICONDATAW nid;
    tray_fill(&nid);
    nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP | NIF_SHOWTIP;
    nid.uCallbackMessage = g_tray.msg;
    nid.hIcon = g_tray.in_session ? g_tray.icon_session : g_tray.icon_normal;
    wcsncpy(nid.szTip, g_tray.tip, sizeof nid.szTip / sizeof nid.szTip[0] - 1);
    if (!Shell_NotifyIconW(NIM_ADD, &nid)) {
        return false;
    }
    /* Versão 4: eventos com posição do clique e menu de contexto "moderno". */
    nid.uVersion = NOTIFYICON_VERSION_4;
    Shell_NotifyIconW(NIM_SETVERSION, &nid);
    g_tray.added = true;
    return true;
}

bool tray_init(HWND owner, UINT callback_msg)
{
    g_tray.owner = owner;
    g_tray.msg = callback_msg;
    UINT dpi = GetDpiForWindow(owner);
    int small = GetSystemMetricsForDpi(SM_CXSMICON, dpi);
    int big = GetSystemMetricsForDpi(SM_CXICON, dpi);
    g_tray.icon_normal = tray_draw_icon(small, RGB(0, 103, 192));    /* azul */
    g_tray.icon_session = tray_draw_icon(small, RGB(196, 0, 0));     /* vermelho = em sessão */
    g_tray.icon_big = tray_draw_icon(big, RGB(0, 103, 192));
    wcscpy(g_tray.tip, L"RDesk — aguardando conexões");
    return g_tray.icon_normal != NULL && tray_add();
}

void tray_readd(void)
{
    g_tray.added = false;
    tray_add();
}

void tray_destroy(void)
{
    if (g_tray.added) {
        NOTIFYICONDATAW nid;
        tray_fill(&nid);
        Shell_NotifyIconW(NIM_DELETE, &nid);   /* sem isso fica um ícone "fantasma" até passar o mouse */
        g_tray.added = false;
    }
    HICON *icons[] = { &g_tray.icon_normal, &g_tray.icon_session, &g_tray.icon_big };
    for (size_t i = 0; i < sizeof icons / sizeof icons[0]; i++) {
        if (*icons[i] != NULL) {
            DestroyIcon(*icons[i]);
            *icons[i] = NULL;
        }
    }
}

void tray_set_session(bool active, const wchar_t *tooltip)
{
    g_tray.in_session = active;
    wcsncpy(g_tray.tip, tooltip, sizeof g_tray.tip / sizeof g_tray.tip[0] - 1);
    if (!g_tray.added) {
        return;
    }
    NOTIFYICONDATAW nid;
    tray_fill(&nid);
    nid.uFlags = NIF_ICON | NIF_TIP | NIF_SHOWTIP;
    nid.hIcon = active ? g_tray.icon_session : g_tray.icon_normal;
    wcsncpy(nid.szTip, g_tray.tip, sizeof nid.szTip / sizeof nid.szTip[0] - 1);
    Shell_NotifyIconW(NIM_MODIFY, &nid);
}

void tray_notify(const wchar_t *title, const wchar_t *text, bool warning)
{
    if (!g_tray.added) {
        return;
    }
    NOTIFYICONDATAW nid;
    tray_fill(&nid);
    nid.uFlags = NIF_INFO;
    nid.dwInfoFlags = warning ? NIIF_WARNING : NIIF_INFO;
    wcsncpy(nid.szInfoTitle, title, sizeof nid.szInfoTitle / sizeof nid.szInfoTitle[0] - 1);
    wcsncpy(nid.szInfo, text, sizeof nid.szInfo / sizeof nid.szInfo[0] - 1);
    Shell_NotifyIconW(NIM_MODIFY, &nid);
}

HICON tray_app_icon(bool big)
{
    return big ? g_tray.icon_big : g_tray.icon_normal;
}
