#ifndef RDESK_UI_H
#define RDESK_UI_H

/*
 * Visual da janela principal: cores, fontes, formas arredondadas e botões
 * desenhados por nós ("owner-draw").
 *
 * Por que desenhar em vez de usar os controles padrão do Windows? Os botões e
 * caixas de seleção nativos têm a cara do Windows 7 e não aceitam cor de fundo
 * nem cantos arredondados. Desenhando nós mesmos conseguimos o visual "cartões
 * brancos sobre fundo cinza" dos apps modernos, sem nenhuma biblioteca externa.
 *
 * Formas são desenhadas com o GDI+ (gdiplus.dll, presente em todo Windows),
 * só porque ele faz ANTIALIASING: bordas arredondadas suaves. O GDI clássico
 * desenharia cantos serrilhados. Texto continua no GDI (ClearType).
 *
 * Só a thread da UI usa este módulo.
 */

#include <stdbool.h>
#include <windows.h>

/* Paleta (tons neutros + um azul de destaque). */
#define UI_BG            RGB(243, 244, 246)   /* fundo da janela */
#define UI_CARD          RGB(255, 255, 255)   /* cartões */
#define UI_BORDER        RGB(229, 231, 235)
#define UI_INPUT_BORDER  RGB(209, 213, 219)
#define UI_TEXT          RGB(17, 24, 39)
#define UI_MUTED         RGB(107, 114, 128)
#define UI_ACCENT        RGB(37, 99, 235)
#define UI_ACCENT_HOVER  RGB(29, 78, 216)
#define UI_ACCENT_PRESS  RGB(30, 64, 175)
#define UI_ACCENT_LIGHT  RGB(239, 246, 255)
#define UI_SUCCESS       RGB(22, 163, 74)
#define UI_WARN          RGB(217, 119, 6)
#define UI_DANGER        RGB(220, 38, 38)
#define UI_DANGER_HOVER  RGB(185, 28, 28)
#define UI_DANGER_DARK   RGB(153, 27, 27)
#define UI_NONE          ((COLORREF)0xFFFFFFFFu)   /* "sem borda" */

typedef struct ui_fonts {
    HFONT body, body_bold, small, small_bold, title, id;
    HFONT icon, icon_big;   /* Segoe MDL2 Assets: ícones como caracteres */
} ui_fonts;

/* Liga/desliga o GDI+. Sem ele as formas caem para o GDI comum (serrilhado). */
bool ui_init(void);
void ui_shutdown(void);

/* Posse: as fontes são do chamador; liberar com ui_fonts_destroy. */
bool ui_fonts_create(ui_fonts *f, UINT dpi);
void ui_fonts_destroy(ui_fonts *f);

/* Desenho com buffer: tudo é desenhado numa imagem na memória e copiado de
 * uma vez para a tela, senão o usuário vê as camadas surgindo (pisca).
 * `dc` desenha em coordenadas LOCAIS (0,0 = canto do retângulo). */
typedef struct ui_buffer {
    HDC dc, target;
    HBITMAP bmp;
    HGDIOBJ old;
    RECT rc;
} ui_buffer;
void ui_buffer_begin(ui_buffer *b, HDC target, const RECT *rc);
void ui_buffer_end(ui_buffer *b);

void ui_fill(HDC dc, const RECT *rc, COLORREF color);
/* Retângulo arredondado; border = UI_NONE para não ter borda. */
void ui_round_rect(HDC dc, const RECT *rc, int radius, COLORREF fill, COLORREF border, int border_w);
void ui_circle(HDC dc, int cx, int cy, int r, COLORREF fill);
void ui_text(HDC dc, HFONT font, COLORREF color, const RECT *rc, const wchar_t *text, UINT flags);

/* --- Botões desenhados por nós ------------------------------------------- */

typedef enum ui_button_kind {
    UI_BTN_PRIMARY,     /* azul, texto branco: a ação principal */
    UI_BTN_SECONDARY,   /* cinza claro */
    UI_BTN_DANGER,      /* vermelho */
    UI_BTN_ICON,        /* só um ícone, fundo aparece ao passar o mouse */
    UI_BTN_TOGGLE       /* chave liga/desliga (substitui a caixa de seleção) */
} ui_button_kind;

/* Cria o botão. `surface` = cor do que está atrás dele (para os cantos).
 * Posse: o estado interno é liberado sozinho quando o botão é destruído. */
HWND ui_button_create(HWND parent, HINSTANCE inst, int id, ui_button_kind kind,
                      const wchar_t *text, HFONT font, COLORREF surface);
void ui_button_set_surface(HWND btn, COLORREF surface);
void ui_button_set_glyph(HWND btn, wchar_t glyph);   /* UI_BTN_ICON */
bool ui_toggle_get(HWND btn);
void ui_toggle_set(HWND btn, bool on);

/* Trata o WM_DRAWITEM de um botão criado acima. false = não é nosso. */
bool ui_draw_button(const DRAWITEMSTRUCT *dis);

#endif /* RDESK_UI_H */
