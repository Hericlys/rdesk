#include "ui.h"

#include <commctrl.h>   /* SetWindowSubclass */
#include <stdint.h>
#include <stdlib.h>

/* ------------------------------------------------------------------------ */
/* GDI+ "flat API"                                                          */
/* ------------------------------------------------------------------------ */
/*
 * Os headers oficiais do GDI+ são C++. A DLL, porém, exporta funções C puras
 * (a "flat API", que as classes C++ chamam por baixo). Declaramos só as poucas
 * que usamos; os tipos são opacos (ponteiros para structs nunca definidas).
 */
typedef struct gp_graphics gp_graphics;
typedef struct gp_path gp_path;
typedef struct gp_brush gp_brush;
typedef struct gp_pen gp_pen;
typedef struct gp_startup_input {
    UINT32 version;
    void *debug_callback;
    BOOL suppress_background_thread;
    BOOL suppress_external_codecs;
} gp_startup_input;

enum { GP_SMOOTH_ANTIALIAS = 4, GP_PIXEL_OFFSET_HALF = 4, GP_FILL_ALTERNATE = 0, GP_UNIT_PIXEL = 2 };

int WINAPI GdiplusStartup(ULONG_PTR *token, const gp_startup_input *input, void *output);
void WINAPI GdiplusShutdown(ULONG_PTR token);
int WINAPI GdipCreateFromHDC(HDC hdc, gp_graphics **g);
int WINAPI GdipDeleteGraphics(gp_graphics *g);
int WINAPI GdipSetSmoothingMode(gp_graphics *g, int mode);
int WINAPI GdipSetPixelOffsetMode(gp_graphics *g, int mode);
int WINAPI GdipCreatePath(int fill_mode, gp_path **p);
int WINAPI GdipDeletePath(gp_path *p);
int WINAPI GdipAddPathArc(gp_path *p, float x, float y, float w, float h, float start, float sweep);
int WINAPI GdipClosePathFigure(gp_path *p);
int WINAPI GdipCreateSolidFill(uint32_t argb, gp_brush **b);
int WINAPI GdipDeleteBrush(gp_brush *b);
int WINAPI GdipFillPath(gp_graphics *g, gp_brush *b, gp_path *p);
int WINAPI GdipFillEllipse(gp_graphics *g, gp_brush *b, float x, float y, float w, float h);
int WINAPI GdipCreatePen1(uint32_t argb, float width, int unit, gp_pen **pen);
int WINAPI GdipDeletePen(gp_pen *pen);
int WINAPI GdipDrawPath(gp_graphics *g, gp_pen *pen, gp_path *p);

static ULONG_PTR g_gp_token;
static bool g_gp_ok;

bool ui_init(void)
{
    gp_startup_input in = { .version = 1 };
    g_gp_ok = GdiplusStartup(&g_gp_token, &in, NULL) == 0;
    return g_gp_ok;
}

void ui_shutdown(void)
{
    if (g_gp_ok) {
        GdiplusShutdown(g_gp_token);
        g_gp_ok = false;
    }
}

static inline uint32_t argb(COLORREF c)
{
    return 0xFF000000u | ((uint32_t)GetRValue(c) << 16) | ((uint32_t)GetGValue(c) << 8) | GetBValue(c);
}

static gp_graphics *gp_begin(HDC dc)
{
    gp_graphics *g = NULL;
    if (!g_gp_ok || GdipCreateFromHDC(dc, &g) != 0) {
        return NULL;
    }
    GdipSetSmoothingMode(g, GP_SMOOTH_ANTIALIAS);
    /* "Half": o pixel (x,y) cobre de x a x+1, então um retângulo de 0 a w
     * preenche exatamente w pixels (sem meia linha borrada na borda). */
    GdipSetPixelOffsetMode(g, GP_PIXEL_OFFSET_HALF);
    return g;
}

static gp_path *gp_round_path(float x, float y, float w, float h, float r)
{
    gp_path *p = NULL;
    if (GdipCreatePath(GP_FILL_ALTERNATE, &p) != 0) {
        return NULL;
    }
    float d = r * 2.0f;
    if (d > w) {
        d = w;
    }
    if (d > h) {
        d = h;
    }
    if (d < 1.0f) {
        d = 1.0f;
    }
    GdipAddPathArc(p, x, y, d, d, 180.0f, 90.0f);
    GdipAddPathArc(p, x + w - d, y, d, d, 270.0f, 90.0f);
    GdipAddPathArc(p, x + w - d, y + h - d, d, d, 0.0f, 90.0f);
    GdipAddPathArc(p, x, y + h - d, d, d, 90.0f, 90.0f);
    GdipClosePathFigure(p);
    return p;
}

static void gp_fill_round(gp_graphics *g, float x, float y, float w, float h, float r, COLORREF c)
{
    gp_path *p = gp_round_path(x, y, w, h, r);
    gp_brush *b = NULL;
    if (p != NULL && GdipCreateSolidFill(argb(c), &b) == 0) {
        GdipFillPath(g, b, p);
        GdipDeleteBrush(b);
    }
    if (p != NULL) {
        GdipDeletePath(p);
    }
}

/* ------------------------------------------------------------------------ */
/* Primitivas                                                               */
/* ------------------------------------------------------------------------ */

static HFONT make_font(UINT dpi, int px, int weight, const wchar_t *face)
{
    /* Altura negativa = tamanho do caractere (sem o espaço entre linhas), em
     * pixels já escalados para o DPI do monitor. */
    return CreateFontW(-MulDiv(px, (int)dpi, 96), 0, 0, 0, weight, FALSE, FALSE, FALSE,
                       DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                       DEFAULT_PITCH, face);
}

bool ui_fonts_create(ui_fonts *f, UINT dpi)
{
    f->body = make_font(dpi, 14, FW_NORMAL, L"Segoe UI");
    f->body_bold = make_font(dpi, 14, FW_SEMIBOLD, L"Segoe UI");
    f->small = make_font(dpi, 12, FW_NORMAL, L"Segoe UI");
    f->small_bold = make_font(dpi, 11, FW_BOLD, L"Segoe UI");
    f->title = make_font(dpi, 17, FW_SEMIBOLD, L"Segoe UI");
    f->id = make_font(dpi, 21, FW_SEMIBOLD, L"Segoe UI");
    /* Fonte de ícones que vem com o Windows 10/11 (cada ícone é um caractere). */
    f->icon = make_font(dpi, 15, FW_NORMAL, L"Segoe MDL2 Assets");
    f->icon_big = make_font(dpi, 20, FW_NORMAL, L"Segoe MDL2 Assets");
    return f->body && f->body_bold && f->small && f->small_bold && f->title && f->id && f->icon &&
           f->icon_big;
}

void ui_fonts_destroy(ui_fonts *f)
{
    HFONT *all[] = { &f->body, &f->body_bold, &f->small, &f->small_bold, &f->title, &f->id,
                     &f->icon, &f->icon_big };
    for (size_t i = 0; i < sizeof all / sizeof all[0]; i++) {
        if (*all[i] != NULL) {
            DeleteObject(*all[i]);
            *all[i] = NULL;
        }
    }
}

void ui_buffer_begin(ui_buffer *b, HDC target, const RECT *rc)
{
    b->target = target;
    b->rc = *rc;
    int w = rc->right - rc->left, h = rc->bottom - rc->top;
    b->dc = CreateCompatibleDC(target);
    b->bmp = b->dc ? CreateCompatibleBitmap(target, w > 0 ? w : 1, h > 0 ? h : 1) : NULL;
    if (b->bmp == NULL) {
        /* Sem memória para o buffer: desenha direto (pisca, mas funciona). */
        if (b->dc != NULL) {
            DeleteDC(b->dc);
        }
        b->dc = target;
        b->old = NULL;
        SetViewportOrgEx(target, rc->left, rc->top, NULL);
        return;
    }
    b->old = SelectObject(b->dc, b->bmp);
}

void ui_buffer_end(ui_buffer *b)
{
    if (b->dc == b->target) {
        SetViewportOrgEx(b->target, 0, 0, NULL);
        return;
    }
    BitBlt(b->target, b->rc.left, b->rc.top, b->rc.right - b->rc.left, b->rc.bottom - b->rc.top,
           b->dc, 0, 0, SRCCOPY);
    SelectObject(b->dc, b->old);
    DeleteObject(b->bmp);
    DeleteDC(b->dc);
    b->bmp = NULL;
    b->dc = NULL;
}

void ui_fill(HDC dc, const RECT *rc, COLORREF color)
{
    /* SetDCBrushColor + DC_BRUSH: pinta uma cor sem criar/apagar um pincel. */
    SetDCBrushColor(dc, color);
    FillRect(dc, rc, (HBRUSH)GetStockObject(DC_BRUSH));
}

void ui_round_rect(HDC dc, const RECT *rc, int radius, COLORREF fill, COLORREF border, int border_w)
{
    float x = (float)rc->left, y = (float)rc->top;
    float w = (float)(rc->right - rc->left), h = (float)(rc->bottom - rc->top);
    gp_graphics *g = gp_begin(dc);
    if (g == NULL) {
        /* Sem GDI+: GDI comum (cantos serrilhados). */
        SetDCBrushColor(dc, fill == UI_NONE ? RGB(255, 255, 255) : fill);
        SetDCPenColor(dc, border == UI_NONE ? fill : border);
        HGDIOBJ ob = SelectObject(dc, GetStockObject(fill == UI_NONE ? NULL_BRUSH : DC_BRUSH));
        HGDIOBJ op = SelectObject(dc, GetStockObject(DC_PEN));
        RoundRect(dc, rc->left, rc->top, rc->right, rc->bottom, radius * 2, radius * 2);
        SelectObject(dc, ob);
        SelectObject(dc, op);
        return;
    }
    if (fill == UI_NONE) {
        /* Só o contorno (anel de foco): caneta centrada meio traço para dentro. */
        float bw = (float)border_w, half = bw / 2.0f;
        gp_path *p = gp_round_path(x + half, y + half, w - bw, h - bw, (float)radius - half);
        gp_pen *pen = NULL;
        if (p != NULL && GdipCreatePen1(argb(border), bw, GP_UNIT_PIXEL, &pen) == 0) {
            GdipDrawPath(g, pen, p);
            GdipDeletePen(pen);
        }
        if (p != NULL) {
            GdipDeletePath(p);
        }
    } else if (border != UI_NONE && border_w > 0) {
        /* Borda nítida: forma inteira na cor da borda e, por cima, a forma
         * menor (recuada border_w) na cor de dentro. */
        float bw = (float)border_w;
        gp_fill_round(g, x, y, w, h, (float)radius, border);
        gp_fill_round(g, x + bw, y + bw, w - 2 * bw, h - 2 * bw, (float)radius - bw, fill);
    } else {
        gp_fill_round(g, x, y, w, h, (float)radius, fill);
    }
    GdipDeleteGraphics(g);
}

void ui_circle(HDC dc, int cx, int cy, int r, COLORREF fill)
{
    gp_graphics *g = gp_begin(dc);
    if (g == NULL) {
        SetDCBrushColor(dc, fill);
        SetDCPenColor(dc, fill);
        HGDIOBJ ob = SelectObject(dc, GetStockObject(DC_BRUSH));
        HGDIOBJ op = SelectObject(dc, GetStockObject(DC_PEN));
        Ellipse(dc, cx - r, cy - r, cx + r, cy + r);
        SelectObject(dc, ob);
        SelectObject(dc, op);
        return;
    }
    gp_brush *b = NULL;
    if (GdipCreateSolidFill(argb(fill), &b) == 0) {
        GdipFillEllipse(g, b, (float)(cx - r), (float)(cy - r), (float)(2 * r), (float)(2 * r));
        GdipDeleteBrush(b);
    }
    GdipDeleteGraphics(g);
}

void ui_text(HDC dc, HFONT font, COLORREF color, const RECT *rc, const wchar_t *text, UINT flags)
{
    HGDIOBJ old = SelectObject(dc, font);
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, color);
    RECT r = *rc;
    DrawTextW(dc, text, -1, &r, flags | DT_NOPREFIX);
    SelectObject(dc, old);
}

/* ------------------------------------------------------------------------ */
/* Botões                                                                   */
/* ------------------------------------------------------------------------ */

enum { UI_BTN_MAGIC = 0x52444231 };   /* "RDB1": confere que o ponteiro é nosso */

typedef struct ui_btn {
    uint32_t magic;
    ui_button_kind kind;
    HFONT font;          /* emprestada: a janela principal é dona */
    COLORREF surface;
    bool hover;
    bool on;             /* só UI_BTN_TOGGLE */
    wchar_t glyph[2];    /* só UI_BTN_ICON: caractere da fonte de ícones */
} ui_btn;

static ui_btn *btn_state(HWND hwnd)
{
    ui_btn *b = (ui_btn *)GetWindowLongPtrW(hwnd, GWLP_USERDATA);
    return (b != NULL && b->magic == UI_BTN_MAGIC) ? b : NULL;
}

/* "Subclasse": intercepta mensagens do botão antes do tratamento padrão,
 * para saber quando o mouse entra/sai (efeito hover). */
static LRESULT CALLBACK btn_subclass(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR id,
                                     DWORD_PTR ref)
{
    ui_btn *b = (ui_btn *)ref;
    switch (msg) {
    case WM_MOUSEMOVE:
        if (!b->hover) {
            b->hover = true;
            TRACKMOUSEEVENT tme = { .cbSize = sizeof tme, .dwFlags = TME_LEAVE, .hwndTrack = hwnd };
            TrackMouseEvent(&tme);   /* pede um WM_MOUSELEAVE quando o mouse sair */
            InvalidateRect(hwnd, NULL, FALSE);
        }
        break;
    case WM_MOUSELEAVE:
        b->hover = false;
        InvalidateRect(hwnd, NULL, FALSE);
        break;
    case WM_LBUTTONDBLCLK:
        /* Botão owner-draw transforma o 2º clique rápido em "duplo clique" e
         * engole o clique: a chave não mudaria. Tratamos como clique normal. */
        msg = WM_LBUTTONDOWN;
        break;
    case WM_ERASEBKGND:
        return 1;   /* o WM_DRAWITEM pinta tudo */
    case WM_NCDESTROY:
        RemoveWindowSubclass(hwnd, btn_subclass, id);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        free(b);
        return DefSubclassProc(hwnd, msg, wp, lp);
    default:
        break;
    }
    return DefSubclassProc(hwnd, msg, wp, lp);
}

HWND ui_button_create(HWND parent, HINSTANCE inst, int id, ui_button_kind kind,
                      const wchar_t *text, HFONT font, COLORREF surface)
{
    ui_btn *b = calloc(1, sizeof *b);
    if (b == NULL) {
        return NULL;
    }
    *b = (ui_btn){ .magic = UI_BTN_MAGIC, .kind = kind, .font = font, .surface = surface };
    /* O texto continua sendo o "nome" do botão para leitores de tela, mesmo
     * quando só desenhamos um ícone ou uma chave. */
    HWND h = CreateWindowExW(0, L"BUTTON", text, WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
                             0, 0, 10, 10, parent, (HMENU)(INT_PTR)id, inst, NULL);
    if (h == NULL || !SetWindowSubclass(h, btn_subclass, 1, (DWORD_PTR)b)) {
        if (h != NULL) {
            DestroyWindow(h);
        }
        free(b);
        return NULL;
    }
    /* A partir daqui o botão é dono de `b` (liberado no WM_NCDESTROY). */
    SetWindowLongPtrW(h, GWLP_USERDATA, (LONG_PTR)b);
    SendMessageW(h, WM_SETFONT, (WPARAM)font, FALSE);
    return h;
}

void ui_button_set_surface(HWND btn, COLORREF surface)
{
    ui_btn *b = btn_state(btn);
    if (b != NULL && b->surface != surface) {
        b->surface = surface;
        InvalidateRect(btn, NULL, FALSE);
    }
}

void ui_button_set_glyph(HWND btn, wchar_t glyph)
{
    ui_btn *b = btn_state(btn);
    if (b != NULL) {
        b->glyph[0] = glyph;
        b->glyph[1] = 0;
        InvalidateRect(btn, NULL, FALSE);
    }
}

bool ui_toggle_get(HWND btn)
{
    const ui_btn *b = btn_state(btn);
    return b != NULL && b->on;
}

void ui_toggle_set(HWND btn, bool on)
{
    ui_btn *b = btn_state(btn);
    if (b != NULL && b->on != on) {
        b->on = on;
        InvalidateRect(btn, NULL, FALSE);
    }
}

static void draw_toggle(HDC dc, const RECT *r, const ui_btn *b, int s2)
{
    /* Trilho em forma de pílula + bolinha branca (à direita = ligado). */
    int h = r->bottom - r->top - 2 * s2;
    RECT track = { r->left + s2, r->top + s2, r->right - s2, r->bottom - s2 };
    COLORREF c = b->on ? (b->hover ? UI_ACCENT_HOVER : UI_ACCENT)
                       : (b->hover ? RGB(190, 195, 203) : RGB(209, 213, 219));
    ui_round_rect(dc, &track, h / 2, c, UI_NONE, 0);
    int kr = h / 2 - MulDiv(s2, 3, 2);
    int cy = (track.top + track.bottom) / 2;
    int cx = b->on ? track.right - h / 2 : track.left + h / 2;
    ui_circle(dc, cx, cy, kr, RGB(255, 255, 255));
}

bool ui_draw_button(const DRAWITEMSTRUCT *dis)
{
    const ui_btn *b = dis->CtlType == ODT_BUTTON ? btn_state(dis->hwndItem) : NULL;
    if (b == NULL) {
        return false;
    }
    int dpi = (int)GetDpiForWindow(dis->hwndItem);
    int s2 = MulDiv(2, dpi, 96);
    ui_buffer buf;
    ui_buffer_begin(&buf, dis->hDC, &dis->rcItem);
    HDC dc = buf.dc;
    RECT r = { 0, 0, dis->rcItem.right - dis->rcItem.left, dis->rcItem.bottom - dis->rcItem.top };
    ui_fill(dc, &r, b->surface);

    bool pressed = (dis->itemState & ODS_SELECTED) != 0;
    bool disabled = (dis->itemState & ODS_DISABLED) != 0;
    /* Anel de foco só para quem usa o teclado (Tab): ODS_NOFOCUSRECT vem
     * ligado enquanto a pessoa só usou o mouse. */
    bool focus = (dis->itemState & ODS_FOCUS) && !(dis->itemState & ODS_NOFOCUSRECT);
    RECT body = { r.left + s2, r.top + s2, r.right - s2, r.bottom - s2 };   /* espaço do anel */
    int radius = MulDiv(7, dpi, 96);

    wchar_t text[96];
    GetWindowTextW(dis->hwndItem, text, 96);
    COLORREF fg = UI_TEXT;
    switch (b->kind) {
    case UI_BTN_PRIMARY:
    case UI_BTN_DANGER: {
        bool primary = b->kind == UI_BTN_PRIMARY;
        COLORREF fill = disabled ? RGB(156, 163, 175)
                      : pressed  ? (primary ? UI_ACCENT_PRESS : UI_DANGER_DARK)
                      : b->hover ? (primary ? UI_ACCENT_HOVER : UI_DANGER_HOVER)
                                 : (primary ? UI_ACCENT : UI_DANGER);
        ui_round_rect(dc, &body, radius, fill, UI_NONE, 0);
        fg = RGB(255, 255, 255);
        break;
    }
    case UI_BTN_SECONDARY: {
        COLORREF fill = pressed ? RGB(229, 231, 235) : b->hover ? RGB(243, 244, 246) : RGB(249, 250, 251);
        ui_round_rect(dc, &body, radius, fill, UI_INPUT_BORDER, 1);
        fg = disabled ? UI_MUTED : UI_TEXT;
        break;
    }
    case UI_BTN_ICON:
        if (pressed || b->hover) {
            ui_round_rect(dc, &body, radius, pressed ? RGB(229, 231, 235) : RGB(243, 244, 246), UI_NONE, 0);
        }
        fg = b->hover ? UI_TEXT : UI_MUTED;
        break;
    case UI_BTN_TOGGLE:
        draw_toggle(dc, &r, b, s2);
        text[0] = L'\0';   /* o rótulo da chave é desenhado pela janela, ao lado */
        break;
    }
    if (text[0] != L'\0') {
        if (b->kind == UI_BTN_ICON) {
            /* Ícone: o texto da janela é o nome; o desenho é o caractere da fonte de ícones. */
            ui_text(dc, b->font, fg, &body, b->glyph, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        } else {
            ui_text(dc, b->font, fg, &body, text, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        }
    }
    if (focus) {
        int ring = b->kind == UI_BTN_TOGGLE ? (r.bottom - r.top) / 2 : radius + s2;
        ui_round_rect(dc, &r, ring, UI_NONE, UI_ACCENT, s2);
    }
    ui_buffer_end(&buf);
    return true;
}
