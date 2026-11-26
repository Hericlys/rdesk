/*
 * rdesk.exe: interface Win32 do RDesk (M3).
 *
 * Esta é a camada mais externa: só sabe desenhar janelas e repassar eventos.
 * Toda a lógica de rede, vídeo e criptografia está em rd_session/rd_crypto.
 *
 * Regra de threads da UI: janelas só são tocadas pela thread da UI. As
 * threads de rede avisam via PostMessage (não bloqueia, não causa deadlock).
 * Exceção: os diálogos de consentimento/confirmação de ID são MessageBox
 * SEM janela dona, abertos na própria thread de rede (bloqueiam só ela).
 */

#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>
#include <commctrl.h>   /* EM_SETCUEBANNER (texto de exemplo no campo de IP) */
#include <windowsx.h>

#include "rd/base/err.h"
#include "rd/crypto/crypto.h"
#include "rd/crypto/identity.h"
#include "rd/platform/fs.h"
#include "rd/platform/net.h"
#include "rd/proto/proto.h"
#include "rd/session/host.h"
#include "rd/session/viewer.h"
#include "rd/trust/known_hosts.h"

#define WM_APP_HOST_EVENT   (WM_APP + 1)
#define WM_APP_VIEWER_EVENT (WM_APP + 2)
#define WM_APP_VERIFY       (WM_APP + 3)   /* rede -> UI: confirmar o ID (lParam = verify_req*) */

enum { ID_EDIT_IP = 101, ID_BTN_CONNECT, ID_BTN_END };

static const wchar_t MAIN_CLASS[] = L"RDeskMain";
static const wchar_t VIEWER_CLASS[] = L"RDeskViewer";

/* Estado da janela principal: tocado SOMENTE pela thread da UI, exceto os
 * campos marcados como "só leitura depois do WinMain" (escritos antes de
 * qualquer thread de rede existir e nunca mais alterados). */
typedef struct app_state {
    HINSTANCE inst;
    HWND main;                       /* só leitura depois do WM_CREATE */
    HWND lbl_id, lbl_ips, lbl_status, btn_end, edit_ip, btn_connect, lbl_footer;
    HFONT font, font_id;
    rd_host *host;
    bool session_active;
    rd_identity *identity;           /* só leitura depois do WinMain */
    char my_id[RD_ID_STR_SIZE];      /* só leitura depois do WinMain */
    char known_hosts_path[RD_PATH_MAX];   /* idem */
} app_state;

static app_state g_app;

/* Protege o arquivo de hosts confiáveis: duas janelas de viewer podem
 * confirmar IDs ao mesmo tempo, cada uma na sua thread de rede. */
static SRWLOCK g_trust_lock = SRWLOCK_INIT;

/* ------------------------------------------------------------------------ */
/* Utilitários                                                              */
/* ------------------------------------------------------------------------ */

static void utf8_to_wide(const char *s, wchar_t *out, int cap)
{
    if (MultiByteToWideChar(CP_UTF8, 0, s, -1, out, cap) == 0) {
        out[0] = L'\0';
    }
}

static int scale_px(HWND hwnd, int v)
{
    return MulDiv(v, (int)GetDpiForWindow(hwnd), 96);
}

/* ------------------------------------------------------------------------ */
/* Callbacks do host (rodam na THREAD DO HOST, nunca na da UI)              */
/* ------------------------------------------------------------------------ */

typedef struct host_note {
    rd_host_event ev;
    rd_err err;
    wchar_t peer[RD_NET_ADDR_MAX];
    wchar_t peer_id[RD_ID_STR_SIZE];
} host_note;

static bool on_host_consent(void *user, const char *peer, const char *peer_id)
{
    (void)user;
    wchar_t wpeer[RD_NET_ADDR_MAX], wid[RD_ID_STR_SIZE];
    utf8_to_wide(peer, wpeer, RD_NET_ADDR_MAX);
    utf8_to_wide(peer_id, wid, RD_ID_STR_SIZE);
    wchar_t msg[480];
    swprintf(msg, sizeof msg / sizeof msg[0],
             L"O computador %ls quer VER e CONTROLAR esta tela.\n\n"
             L"ID dele:  %ls\n\n"
             L"Só aceite se você reconhece esse pedido (o ID aparece na janela do "
             L"RDesk do outro computador).\n\nPermitir o acesso?", wpeer, wid);
    /* MB_DEFBUTTON2: "Não" é o padrão; um Enter acidental não libera o acesso. */
    int r = MessageBoxW(NULL, msg, L"RDesk — pedido de acesso",
                        MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 | MB_TOPMOST | MB_SETFOREGROUND);
    return r == IDYES;
}

static void on_host_event(void *user, rd_host_event ev, const char *peer, const char *peer_id,
                          rd_err err)
{
    (void)user;
    host_note *n = malloc(sizeof *n);
    if (n == NULL) {
        return;
    }
    n->ev = ev;
    n->err = err;
    utf8_to_wide(peer, n->peer, RD_NET_ADDR_MAX);
    utf8_to_wide(peer_id, n->peer_id, RD_ID_STR_SIZE);
    /* Posse de `n` passa para a thread da UI, que libera ao tratar a mensagem.
     * Se o post falhar (janela já destruída), a posse volta para nós. */
    if (!PostMessageW(g_app.main, WM_APP_HOST_EVENT, 0, (LPARAM)n)) {
        free(n);
    }
}

/* ------------------------------------------------------------------------ */
/* Janela do viewer                                                         */
/* ------------------------------------------------------------------------ */

/* Etapa da conexão, mostrada no centro da janela enquanto não há imagem.
 * Antes, a janela dizia "aguardando o outro aceitar" mesmo quando o que faltava
 * era VOCÊ confirmar o ID: quem via isso esperava o outro lado, que nunca era
 * perguntado (bug relatado no teste entre dois PCs). */
typedef enum viewer_phase {
    PHASE_CONNECTING,       /* TCP + TLS */
    PHASE_CONFIRM_ID,       /* esperando o usuário DESTE PC confirmar o ID */
    PHASE_AWAITING_PEER     /* pedido enviado: esperando o "sim" no outro PC */
} viewer_phase;

typedef struct viewer_win {
    HWND hwnd;           /* escrito antes do rd_viewer_start; só leitura depois */
    rd_viewer *v;
    wchar_t target[128];
    RECT dst;            /* onde a imagem foi desenhada (para mapear o mouse) */
    uint32_t src_w, src_h;
    bool codec_shown;
    viewer_phase phase;  /* só a thread da UI */
    atomic_bool closing; /* a janela está fechando: a rede para de esperar a UI */
} viewer_win;

static void on_viewer_event(void *user, rd_viewer_event ev, rd_err err)
{
    /* Thread de rede -> UI: só um PostMessage, nada de tocar na janela aqui. */
    const viewer_win *vw = user;
    PostMessageW(vw->hwnd, WM_APP_VIEWER_EVENT, (WPARAM)ev, (LPARAM)err);
}

/* --- Hosts confiáveis (TOFU) ------------------------------------------------
 * O arquivo é relido a cada verificação: outra janela pode ter acabado de
 * gravar. O lock cobre só ler/gravar o arquivo, NUNCA o diálogo (que pode
 * ficar aberto por minutos). */

static rd_known_hosts *trust_load_locked(void)
{
    rd_known_hosts *kh = NULL;
    if (rd_known_hosts_create(&kh) != RD_OK) {
        return NULL;
    }
    uint8_t *text = NULL;
    size_t len = 0;
    if (rd_fs_read_file(g_app.known_hosts_path, RD_KH_MAX_FILE, &text, &len) == RD_OK) {
        rd_known_hosts_parse(kh, (const char *)text, len);
    }
    free(text);
    return kh;
}

static rd_trust_state trust_check(const char *host, const uint8_t fp[RD_FP_SIZE])
{
    AcquireSRWLockExclusive(&g_trust_lock);
    rd_known_hosts *kh = trust_load_locked();
    rd_trust_state st = kh ? rd_known_hosts_check(kh, host, fp) : RD_TRUST_NEW;
    rd_known_hosts_destroy(&kh);
    ReleaseSRWLockExclusive(&g_trust_lock);
    return st;
}

static void trust_remember(const char *host, const uint8_t fp[RD_FP_SIZE])
{
    AcquireSRWLockExclusive(&g_trust_lock);
    rd_known_hosts *kh = trust_load_locked();
    char *text = NULL;
    size_t len = 0;
    if (kh != NULL && rd_known_hosts_trust(kh, host, fp) == RD_OK &&
        rd_known_hosts_serialize(kh, &text, &len) == RD_OK) {
        rd_fs_write_file(g_app.known_hosts_path, text, len);   /* falha = pergunta de novo depois */
    }
    free(text);
    rd_known_hosts_destroy(&kh);
    ReleaseSRWLockExclusive(&g_trust_lock);
}

/*
 * Confirmação do ID: a pergunta é feita pela THREAD DA UI, num diálogo
 * modal PRESO à janela do viewer (centralizado nela, impossível de ficar
 * escondido atrás dela). A thread de rede só posta o pedido e espera a resposta.
 *
 * Posse do pedido: contada por referência (2 = rede + UI). Qualquer um dos
 * dois pode terminar primeiro: a janela pode ser fechada com o diálogo aberto
 * (a rede desiste) ou a rede pode desistir antes de a UI ler a mensagem.
 * Quem soltar a última referência libera.
 */
typedef struct verify_req {
    atomic_int refs;
    HANDLE done;               /* evento manual: a UI respondeu */
    atomic_bool answer;
    rd_trust_state state;
    wchar_t host[256];
    wchar_t id[RD_ID_STR_SIZE];
} verify_req;

static void verify_req_release(verify_req *r)
{
    if (atomic_fetch_sub(&r->refs, 1) == 1) {
        CloseHandle(r->done);
        free(r);
    }
}

/* Thread da UI: mostra o diálogo e devolve a resposta à thread de rede. */
static void viewer_ask_identity(HWND hwnd, viewer_win *vw, verify_req *r)
{
    vw->phase = PHASE_CONFIRM_ID;
    InvalidateRect(hwnd, NULL, FALSE);
    /* Depois do MessageBox, NÃO tocar em vw: se a janela foi fechada durante o
     * diálogo, vw já foi liberado (WM_DESTROY roda dentro do loop modal). */
    wchar_t msg[900];
    UINT icon;
    if (r->state == RD_TRUST_NEW) {
        icon = MB_ICONQUESTION;
        swprintf(msg, sizeof msg / sizeof msg[0],
                 L"Primeira conexão com %ls.\n\n"
                 L"ID apresentado:   %ls\n\n"
                 L"Confira se é EXATAMENTE o ID mostrado na janela do RDesk no outro "
                 L"computador. Isso garante que ninguém na rede está se passando por ele.\n\n"
                 L"O ID confere? (o pedido de acesso só aparece lá depois do seu \"Sim\")",
                 r->host, r->id);
    } else {
        icon = MB_ICONERROR;
        swprintf(msg, sizeof msg / sizeof msg[0],
                 L"ATENÇÃO: a identidade de %ls MUDOU desde a última conexão.\n\n"
                 L"ID apresentado agora:   %ls\n\n"
                 L"Isso acontece se o RDesk foi reinstalado ou se o IP agora pertence a "
                 L"outro computador. Mas também pode ser alguém tentando se passar por ele.\n\n"
                 L"Só continue se você conferiu este ID na tela do outro computador.\n\n"
                 L"Confiar na nova identidade?", r->host, r->id);
    }
    SetForegroundWindow(hwnd);
    int res = MessageBoxW(hwnd, msg, L"RDesk — confirmar identidade",
                          MB_YESNO | icon | MB_DEFBUTTON2 | MB_SETFOREGROUND);
    atomic_store(&r->answer, res == IDYES);
    SetEvent(r->done);
    verify_req_release(r);   /* a referência da UI */
}

/* Roda na THREAD DE REDE do viewer, logo após o handshake TLS. */
static bool on_viewer_verify(void *user, const char *host, const uint8_t fp[RD_FP_SIZE])
{
    viewer_win *vw = user;
    rd_trust_state st = trust_check(host, fp);
    if (st == RD_TRUST_KNOWN) {
        return true;   /* já confirmado antes: conecta direto */
    }

    verify_req *r = calloc(1, sizeof *r);
    if (r == NULL || (r->done = CreateEventW(NULL, TRUE, FALSE, NULL)) == NULL) {
        free(r);
        return false;
    }
    atomic_init(&r->refs, 2);
    atomic_init(&r->answer, false);
    r->state = st;
    char id8[RD_ID_STR_SIZE];
    rd_fp_to_id(fp, id8);
    utf8_to_wide(id8, r->id, RD_ID_STR_SIZE);
    utf8_to_wide(host, r->host, 256);

    if (!PostMessageW(vw->hwnd, WM_APP_VERIFY, 0, (LPARAM)r)) {
        verify_req_release(r);   /* a UI nunca vai receber: soltamos a parte dela também */
        verify_req_release(r);
        return false;
    }
    /* Espera a resposta em fatias, para desistir se a janela fechar. */
    while (WaitForSingleObject(r->done, 100) == WAIT_TIMEOUT) {
        if (atomic_load(&vw->closing)) {
            break;
        }
    }
    bool yes = atomic_load(&r->answer);
    verify_req_release(r);   /* a referência da rede */
    if (yes) {
        trust_remember(host, fp);
    }
    return yes;
}

static const wchar_t *viewer_error_text(rd_err err)
{
    switch (err) {
    case RD_ERR_UNTRUSTED:
        return L"Conexão cancelada: a identidade do outro computador não foi confirmada.";
    case RD_ERR_CRYPTO:
        return L"Não foi possível estabelecer a conexão segura (TLS 1.3).\n\n"
               L"Confira se os dois computadores estão com a mesma versão do RDesk.";
    case RD_ERR_DENIED: return L"O outro computador recusou a conexão.";
    case RD_ERR_CLOSED: return L"A sessão foi encerrada pelo outro computador.";
    case RD_ERR_UNREACHABLE:
        return L"O outro computador NÃO RESPONDEU (nenhum sinal chegou de volta).\n\n"
               L"Quase sempre é o Firewall do Windows DELE bloqueando o RDesk. "
               L"Também pode ser IP errado ou PC em outra rede.\n\n"
               L"No outro computador:\n"
               L"• use o IP que começa com 192.168 ou 10. mostrado na janela do RDesk;\n"
               L"• em Firewall do Windows > \"Permitir um aplicativo\", libere o rdesk.exe "
               L"(marque Particular E Público; em rede de empresa, Domínio também).\n"
               L"Se lá apareceu o aviso do Firewall e alguém clicou em Cancelar, o Windows "
               L"passou a BLOQUEAR o RDesk: remova esse bloqueio na mesma tela.";
    case RD_ERR_NOT_FOUND:
        return L"O outro computador respondeu, mas RECUSOU a conexão: nada está recebendo "
               L"conexões na porta 47070 dele.\n\n"
               L"Confira se o RDesk está aberto lá e se a janela dele diz "
               L"\"Aguardando conexões\" (e não \"porta já está em uso\").";
    case RD_ERR_TIMEOUT:
        return L"Tempo esgotado esperando o outro computador.\n\n"
               L"Ninguém respondeu ao pedido de acesso a tempo?";
    case RD_ERR_INVALID_ARG: return L"Endereço inválido.";
    case RD_ERR_PROTOCOL: return L"O outro lado enviou dados inválidos (versões diferentes?).";
    default:
        return L"Não foi possível conectar.\n\nVerifique o IP, se o RDesk está aberto no outro PC "
               L"e se ele foi liberado no Firewall do Windows.";
    }
}

static void viewer_paint(HWND hwnd, viewer_win *vw)
{
    PAINTSTRUCT ps;
    HDC hdc = BeginPaint(hwnd, &ps);
    RECT cr;
    GetClientRect(hwnd, &cr);
    HBRUSH black = (HBRUSH)GetStockObject(BLACK_BRUSH);

    const uint8_t *px = NULL;
    uint32_t w = 0, h = 0;
    if (vw->v != NULL && rd_viewer_lock_frame(vw->v, &px, &w, &h)) {
        /* Ajusta a imagem à janela mantendo a proporção (letterbox). */
        int cw = cr.right, ch = cr.bottom;
        double sx = (double)cw / w, sy = (double)ch / h;
        double s = sx < sy ? sx : sy;
        int dw = (int)(w * s), dh = (int)(h * s);
        vw->dst = (RECT){ (cw - dw) / 2, (ch - dh) / 2, (cw - dw) / 2 + dw, (ch - dh) / 2 + dh };
        vw->src_w = w;
        vw->src_h = h;

        BITMAPINFO bmi;
        ZeroMemory(&bmi, sizeof bmi);
        bmi.bmiHeader.biSize = sizeof bmi.bmiHeader;
        bmi.bmiHeader.biWidth = (LONG)w;
        bmi.bmiHeader.biHeight = -(LONG)h;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;

        /* HALFTONE: redução com boa qualidade (texto legível). */
        SetStretchBltMode(hdc, HALFTONE);
        SetBrushOrgEx(hdc, 0, 0, NULL);
        StretchDIBits(hdc, vw->dst.left, vw->dst.top, dw, dh, 0, 0, (int)w, (int)h,
                      px, &bmi, DIB_RGB_COLORS, SRCCOPY);
        rd_viewer_unlock_frame(vw->v);   /* lock solto logo após copiar os pixels */

        ExcludeClipRect(hdc, vw->dst.left, vw->dst.top, vw->dst.right, vw->dst.bottom);
        FillRect(hdc, &cr, black);       /* faixas pretas ao redor */
    } else {
        FillRect(hdc, &cr, black);
        SetTextColor(hdc, RGB(230, 230, 230));
        SetBkMode(hdc, TRANSPARENT);
        SelectObject(hdc, g_app.font);
        static const wchar_t *const TEXT[] = {
            [PHASE_CONNECTING] = L"Conectando…",
            [PHASE_CONFIRM_ID] = L"Confira o ID do outro computador na janela de confirmação\n"
                                 L"(o pedido de acesso só aparece lá depois do seu \"Sim\").",
            [PHASE_AWAITING_PEER] = L"Pedido enviado.\n\nAguardando a pessoa no outro computador "
                                    L"clicar em \"Sim\" no RDesk dela.",
        };
        /* DrawText não centraliza na vertical com várias linhas: mede e desloca. */
        RECT tr = cr;
        DrawTextW(hdc, TEXT[vw->phase], -1, &tr, DT_CENTER | DT_WORDBREAK | DT_CALCRECT);
        int text_h = tr.bottom - tr.top;
        tr = cr;
        tr.top = (cr.bottom - text_h) / 2;
        DrawTextW(hdc, TEXT[vw->phase], -1, &tr, DT_CENTER | DT_WORDBREAK);
    }
    EndPaint(hwnd, &ps);
}

/* Converte um ponto da janela para pixels da tela remota. */
static bool viewer_map_point(const viewer_win *vw, int cx, int cy, uint16_t *hx, uint16_t *hy)
{
    int dw = vw->dst.right - vw->dst.left;
    int dh = vw->dst.bottom - vw->dst.top;
    if (vw->src_w == 0 || dw <= 0 || dh <= 0) {
        return false;
    }
    int64_t x = (int64_t)(cx - vw->dst.left) * vw->src_w / dw;
    int64_t y = (int64_t)(cy - vw->dst.top) * vw->src_h / dh;
    x = x < 0 ? 0 : (x >= vw->src_w ? vw->src_w - 1 : x);
    y = y < 0 ? 0 : (y >= vw->src_h ? vw->src_h - 1 : y);
    *hx = (uint16_t)x;
    *hy = (uint16_t)y;
    return true;
}

static void viewer_send_mouse(viewer_win *vw, int cx, int cy, rd_mouse_action action, int16_t wheel)
{
    rd_msg_mouse m = { .action = (uint8_t)action, .wheel = wheel };
    if (vw->v != NULL && viewer_map_point(vw, cx, cy, &m.x, &m.y)) {
        rd_viewer_send_mouse(vw->v, &m);
    }
}

/* Ao perder o foco (ex.: Alt+Tab local), solta modificadores no host para
 * nenhuma tecla ficar "presa" lá. */
static void viewer_release_modifiers(viewer_win *vw)
{
    static const rd_msg_key mods[] = {
        { 0x2A, VK_LSHIFT, 0 }, { 0x36, VK_RSHIFT, 0 },
        { 0x1D, VK_LCONTROL, 0 }, { 0x1D, VK_RCONTROL, RD_KEY_FLAG_EXTENDED },
        { 0x38, VK_LMENU, 0 }, { 0x38, VK_RMENU, RD_KEY_FLAG_EXTENDED },
        { 0x5B, VK_LWIN, RD_KEY_FLAG_EXTENDED },
    };
    if (vw->v == NULL) {
        return;
    }
    for (size_t i = 0; i < sizeof mods / sizeof mods[0]; i++) {
        rd_viewer_send_key(vw->v, &mods[i]);
    }
}

static LRESULT CALLBACK viewer_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    viewer_win *vw = (viewer_win *)GetWindowLongPtrW(hwnd, GWLP_USERDATA);

    switch (msg) {
    case WM_NCCREATE: {
        const CREATESTRUCTW *cs = (const CREATESTRUCTW *)lp;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, (LONG_PTR)cs->lpCreateParams);
        break;
    }
    case WM_APP_VERIFY:
        viewer_ask_identity(hwnd, vw, (verify_req *)lp);   /* NÃO usar vw depois daqui */
        return 0;
    case WM_APP_VIEWER_EVENT: {
        rd_viewer_event ev = (rd_viewer_event)wp;
        rd_err err = (rd_err)lp;
        if (ev == RD_VIEWER_AWAITING_CONSENT) {
            vw->phase = PHASE_AWAITING_PEER;
            InvalidateRect(hwnd, NULL, FALSE);
        } else if (ev == RD_VIEWER_CONNECTED) {
            wchar_t title[200];
            swprintf(title, sizeof title / sizeof title[0], L"RDesk — controlando %ls", vw->target);
            SetWindowTextW(hwnd, title);
        } else if (ev == RD_VIEWER_RESIZED || ev == RD_VIEWER_FRAME) {
            if (ev == RD_VIEWER_FRAME && !vw->codec_shown && vw->v != NULL) {
                /* Mostra o codec negociado no título (útil para diagnosticar). */
                vw->codec_shown = true;
                wchar_t title[220];
                swprintf(title, sizeof title / sizeof title[0], L"RDesk — controlando %ls  ·  %ls",
                         vw->target, rd_viewer_is_h264(vw->v) ? L"H.264" : L"tiles");
                SetWindowTextW(hwnd, title);
            }
            InvalidateRect(hwnd, NULL, FALSE);
        } else if (ev == RD_VIEWER_CLOSED) {
            if (err != RD_OK) {
                MessageBoxW(hwnd, viewer_error_text(err), L"RDesk", MB_OK | MB_ICONINFORMATION);
            }
            DestroyWindow(hwnd);
        }
        return 0;
    }
    case WM_PAINT:
        viewer_paint(hwnd, vw);
        return 0;
    case WM_ERASEBKGND:
        return 1;   /* tudo é pintado no WM_PAINT: evita piscar */
    case WM_SIZE:
        InvalidateRect(hwnd, NULL, FALSE);
        return 0;

    case WM_MOUSEMOVE:
        viewer_send_mouse(vw, GET_X_LPARAM(lp), GET_Y_LPARAM(lp), RD_MOUSE_MOVE, 0);
        return 0;
    case WM_LBUTTONDOWN:
    case WM_RBUTTONDOWN:
    case WM_MBUTTONDOWN:
        SetCapture(hwnd);   /* continua recebendo o mouse ao arrastar para fora */
        viewer_send_mouse(vw, GET_X_LPARAM(lp), GET_Y_LPARAM(lp),
                          msg == WM_LBUTTONDOWN ? RD_MOUSE_LEFT_DOWN :
                          msg == WM_RBUTTONDOWN ? RD_MOUSE_RIGHT_DOWN : RD_MOUSE_MIDDLE_DOWN, 0);
        return 0;
    case WM_LBUTTONUP:
    case WM_RBUTTONUP:
    case WM_MBUTTONUP:
        ReleaseCapture();
        viewer_send_mouse(vw, GET_X_LPARAM(lp), GET_Y_LPARAM(lp),
                          msg == WM_LBUTTONUP ? RD_MOUSE_LEFT_UP :
                          msg == WM_RBUTTONUP ? RD_MOUSE_RIGHT_UP : RD_MOUSE_MIDDLE_UP, 0);
        return 0;
    case WM_MOUSEWHEEL: {
        POINT pt = { GET_X_LPARAM(lp), GET_Y_LPARAM(lp) };   /* vem em coordenadas de tela */
        ScreenToClient(hwnd, &pt);
        viewer_send_mouse(vw, pt.x, pt.y, RD_MOUSE_WHEEL, (int16_t)GET_WHEEL_DELTA_WPARAM(wp));
        return 0;
    }

    case WM_KEYDOWN:
    case WM_KEYUP:
    case WM_SYSKEYDOWN:
    case WM_SYSKEYUP: {
        uint32_t bits = (uint32_t)(ULONG_PTR)lp;
        rd_msg_key k = {
            .scan = (uint16_t)((bits >> 16) & 0xFFu),
            .vk = (uint16_t)wp,
            .flags = (uint8_t)(((msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN) ? RD_KEY_FLAG_DOWN : 0u) |
                               ((bits & (1u << 24)) ? RD_KEY_FLAG_EXTENDED : 0u)),
        };
        if (vw->v != NULL) {
            rd_viewer_send_key(vw->v, &k);
        }
        return 0;   /* não repassa: Alt não abre o menu local; Alt+F4 vai para o host */
    }
    case WM_KILLFOCUS:
        viewer_release_modifiers(vw);
        return 0;

    case WM_DESTROY:
        if (vw != NULL) {
            atomic_store(&vw->closing, true);   /* a rede para de esperar o diálogo */
            /* Pedido de confirmação ainda na fila (nunca será mostrado): solta a
             * referência da UI, senão vaza. */
            MSG pending;
            while (PeekMessageW(&pending, hwnd, WM_APP_VERIFY, WM_APP_VERIFY, PM_REMOVE)) {
                verify_req_release((verify_req *)pending.lParam);
            }
            rd_viewer_stop(&vw->v);   /* espera a thread de rede: sem callbacks depois disto */
            free(vw);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        }
        return 0;
    default:
        break;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void viewer_open(const wchar_t *target)
{
    char host8[256];
    if (WideCharToMultiByte(CP_UTF8, 0, target, -1, host8, sizeof host8, NULL, NULL) == 0) {
        MessageBoxW(g_app.main, L"Endereço inválido.", L"RDesk", MB_OK | MB_ICONWARNING);
        return;
    }
    viewer_win *vw = calloc(1, sizeof *vw);
    if (vw == NULL) {
        return;
    }
    wcsncpy(vw->target, target, sizeof vw->target / sizeof vw->target[0] - 1);
    vw->phase = PHASE_CONNECTING;
    atomic_init(&vw->closing, false);

    wchar_t title[200];
    swprintf(title, sizeof title / sizeof title[0], L"RDesk — conectando a %ls…", target);
    HWND hwnd = CreateWindowExW(0, VIEWER_CLASS, title, WS_OVERLAPPEDWINDOW,
                                CW_USEDEFAULT, CW_USEDEFAULT,
                                scale_px(g_app.main, 1280), scale_px(g_app.main, 760),
                                NULL, NULL, g_app.inst, vw);
    if (hwnd == NULL) {
        free(vw);
        return;
    }
    /* A partir daqui a janela é dona de `vw` (libera no WM_DESTROY, depois do
     * join da thread de rede: os callbacks podem usar vw com segurança). */
    vw->hwnd = hwnd;
    rd_viewer_callbacks cb = { .event = on_viewer_event, .verify = on_viewer_verify, .user = vw };
    rd_err err = rd_viewer_start(host8, RD_DEFAULT_PORT, g_app.identity, &cb, &vw->v);
    if (err != RD_OK) {
        MessageBoxW(hwnd, viewer_error_text(err), L"RDesk", MB_OK | MB_ICONWARNING);
        DestroyWindow(hwnd);
        return;
    }
    ShowWindow(hwnd, SW_SHOWNORMAL);
}

/* ------------------------------------------------------------------------ */
/* Janela principal                                                         */
/* ------------------------------------------------------------------------ */

static HWND make_control(HWND parent, const wchar_t *cls, const wchar_t *text, DWORD style,
                         int x, int y, int w, int h, int id)
{
    HWND c = CreateWindowExW(0, cls, text, WS_CHILD | WS_VISIBLE | style,
                             scale_px(parent, x), scale_px(parent, y),
                             scale_px(parent, w), scale_px(parent, h),
                             parent, (HMENU)(INT_PTR)id, g_app.inst, NULL);
    SendMessageW(c, WM_SETFONT, (WPARAM)g_app.font, TRUE);
    return c;
}

static void main_create_controls(HWND hwnd)
{
    int dpi = (int)GetDpiForWindow(hwnd);
    g_app.font = CreateFontW(-MulDiv(10, dpi, 72), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                             DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                             CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");

    char ips8[256] = "";
    rd_net_local_addresses(ips8, sizeof ips8);
    wchar_t ips[256], line[400];
    utf8_to_wide(ips8[0] ? ips8 : "(sem rede)", ips, 256);
    swprintf(line, sizeof line / sizeof line[0], L"Endereço deste PC:  %ls   (porta %d)", ips,
             RD_DEFAULT_PORT);

    /* ID em fonte maior e negrito: é o que o outro usuário vai conferir. */
    g_app.font_id = CreateFontW(-MulDiv(13, dpi, 72), 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
                                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
    wchar_t wid[RD_ID_STR_SIZE], idline[64];
    utf8_to_wide(g_app.my_id, wid, RD_ID_STR_SIZE);
    swprintf(idline, sizeof idline / sizeof idline[0], L"ID:  %ls", wid);

    make_control(hwnd, L"STATIC", L"ESTE COMPUTADOR", 0, 16, 12, 480, 20, 0);
    g_app.lbl_id = make_control(hwnd, L"STATIC", idline, 0, 16, 34, 500, 26, 0);
    SendMessageW(g_app.lbl_id, WM_SETFONT, (WPARAM)g_app.font_id, TRUE);
    g_app.lbl_ips = make_control(hwnd, L"STATIC", line, 0, 16, 62, 500, 20, 0);
    g_app.lbl_status = make_control(hwnd, L"STATIC", L"", 0, 16, 88, 360, 40, 0);
    g_app.btn_end = make_control(hwnd, L"BUTTON", L"Encerrar sessão", WS_TABSTOP | WS_DISABLED,
                                 384, 90, 132, 28, ID_BTN_END);

    make_control(hwnd, L"STATIC", L"CONTROLAR OUTRO COMPUTADOR", 0, 16, 144, 480, 20, 0);
    make_control(hwnd, L"STATIC", L"IP do outro PC:", 0, 16, 172, 100, 20, 0);
    g_app.edit_ip = make_control(hwnd, L"EDIT", L"", WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL,
                                 116, 169, 260, 26, ID_EDIT_IP);
    g_app.btn_connect = make_control(hwnd, L"BUTTON", L"Conectar", WS_TABSTOP | BS_DEFPUSHBUTTON,
                                     384, 168, 132, 28, ID_BTN_CONNECT);
    SendMessageW(g_app.edit_ip, EM_SETCUEBANNER, TRUE, (LPARAM)L"ex.: 192.168.1.20");

    g_app.lbl_footer = make_control(hwnd, L"STATIC",
        L"Conexão criptografada (TLS 1.3). Na 1ª conexão, confira o ID do outro PC.",
        0, 16, 216, 500, 20, 0);
}

static void main_set_status(const wchar_t *text)
{
    SetWindowTextW(g_app.lbl_status, text);
    InvalidateRect(g_app.lbl_status, NULL, TRUE);
}

static void main_on_host_event(host_note *n)
{
    wchar_t text[300];
    switch (n->ev) {
    case RD_HOST_SESSION_STARTED:
        g_app.session_active = true;
        swprintf(text, sizeof text / sizeof text[0],
                 L"● ESTE PC ESTÁ SENDO CONTROLADO por %ls\n   (ID %ls)", n->peer, n->peer_id);
        main_set_status(text);
        EnableWindow(g_app.btn_end, TRUE);
        SetWindowTextW(g_app.main, L"RDesk — EM SESSÃO (sendo controlado)");
        ShowWindow(g_app.main, SW_RESTORE);
        FlashWindow(g_app.main, TRUE);
        break;
    case RD_HOST_SESSION_ENDED: {
        g_app.session_active = false;
        wchar_t why[64];
        utf8_to_wide(rd_err_str(n->err), why, 64);
        swprintf(text, sizeof text / sizeof text[0],
                 L"Sessão com %ls encerrada (%ls).\nAguardando conexões.", n->peer, why);
        main_set_status(text);
        EnableWindow(g_app.btn_end, FALSE);
        SetWindowTextW(g_app.main, L"RDesk");
        break;
    }
    case RD_HOST_REJECTED:
        swprintf(text, sizeof text / sizeof text[0],
                 L"Pedido de %ls recusado.\nAguardando conexões.", n->peer);
        main_set_status(text);
        break;
    default:
        break;
    }
}

static BOOL CALLBACK close_viewer_cb(HWND hwnd, LPARAM lp)
{
    (void)lp;
    wchar_t cls[32];
    if (GetClassNameW(hwnd, cls, 32) && wcscmp(cls, VIEWER_CLASS) == 0) {
        DestroyWindow(hwnd);
    }
    return TRUE;
}

static LRESULT CALLBACK main_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_CREATE:
        g_app.main = hwnd;
        main_create_controls(hwnd);
        return 0;
    case WM_COMMAND:
        if (LOWORD(wp) == ID_BTN_CONNECT || LOWORD(wp) == IDOK) {   /* IDOK = Enter */
            wchar_t ip[128];
            GetWindowTextW(g_app.edit_ip, ip, 128);
            if (ip[0] == L'\0') {
                MessageBoxW(hwnd, L"Digite o IP do outro computador.", L"RDesk", MB_OK | MB_ICONINFORMATION);
            } else {
                viewer_open(ip);
            }
        } else if (LOWORD(wp) == ID_BTN_END && g_app.host != NULL) {
            rd_host_end_session(g_app.host);
        }
        return 0;
    case WM_APP_HOST_EVENT: {
        host_note *n = (host_note *)lp;   /* recebemos a posse da thread do host */
        main_on_host_event(n);
        free(n);
        return 0;
    }
    case WM_CTLCOLORSTATIC: {
        HDC hdc = (HDC)wp;
        SetBkMode(hdc, TRANSPARENT);
        if ((HWND)lp == g_app.lbl_status && g_app.session_active) {
            SetTextColor(hdc, RGB(196, 0, 0));   /* indicador visível de sessão ativa */
        } else if ((HWND)lp == g_app.lbl_footer) {
            SetTextColor(hdc, RGB(110, 110, 110));
        }
        return (LRESULT)GetSysColorBrush(COLOR_WINDOW);
    }
    case WM_DESTROY:
        rd_host_stop(&g_app.host);   /* para o host antes de a janela sumir */
        EnumThreadWindows(GetCurrentThreadId(), close_viewer_cb, 0);
        DeleteObject(g_app.font);
        g_app.font = NULL;
        DeleteObject(g_app.font_id);
        g_app.font_id = NULL;
        PostQuitMessage(0);
        return 0;
    default:
        break;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static bool register_classes(HINSTANCE inst)
{
    WNDCLASSEXW wc = { .cbSize = sizeof wc };
    wc.hInstance = inst;
    wc.hCursor = LoadCursorW(NULL, IDC_ARROW);       /* UNICODE definido no CMake: */
    wc.hIcon = LoadIconW(NULL, IDI_APPLICATION);     /* as macros já são wide */

    wc.lpfnWndProc = main_proc;
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = MAIN_CLASS;
    if (!RegisterClassExW(&wc)) {
        return false;
    }
    wc.lpfnWndProc = viewer_proc;
    wc.hbrBackground = NULL;
    wc.lpszClassName = VIEWER_CLASS;
    return RegisterClassExW(&wc) != 0;
}

/* Carrega (ou cria, na 1ª execução) a identidade deste PC em %LOCALAPPDATA%\RDesk. */
static bool app_load_identity(void)
{
    char dir[RD_PATH_MAX], id_path[RD_PATH_MAX];
    if (rd_fs_app_dir(dir, sizeof dir) != RD_OK) {
        return false;
    }
    snprintf(id_path, sizeof id_path, "%s\\identity.bin", dir);
    snprintf(g_app.known_hosts_path, sizeof g_app.known_hosts_path, "%s\\known_hosts.txt", dir);

    rd_err err = rd_identity_load_or_create(id_path, &g_app.identity);
    if (err == RD_ERR_CRYPTO) {
        /* Nunca trocamos a identidade em silêncio: o usuário decide. */
        int r = MessageBoxW(NULL,
            L"A identidade deste computador não pôde ser aberta (arquivo corrompido "
            L"ou criado por outro usuário do Windows).\n\n"
            L"Criar uma identidade nova? O ID deste PC vai mudar, e quem já se conectou "
            L"a ele verá um aviso de identidade alterada.",
            L"RDesk", MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2);
        if (r != IDYES || rd_fs_remove(id_path) != RD_OK) {
            return false;
        }
        err = rd_identity_load_or_create(id_path, &g_app.identity);
    }
    if (err != RD_OK) {
        return false;
    }
    uint8_t fp[RD_FP_SIZE];
    rd_identity_fingerprint(g_app.identity, fp);
    rd_fp_to_id(fp, g_app.my_id);
    return true;
}

int WINAPI WinMain(HINSTANCE inst, HINSTANCE prev, LPSTR cmdline, int show)
{
    (void)prev;
    (void)cmdline;
    g_app.inst = inst;

    if (rd_net_init() != RD_OK || rd_crypto_init() != RD_OK || !register_classes(inst)) {
        MessageBoxW(NULL, L"Falha ao inicializar o RDesk.", L"RDesk", MB_OK | MB_ICONERROR);
        return 1;
    }
    if (!app_load_identity()) {
        MessageBoxW(NULL, L"Não foi possível carregar a identidade deste computador.", L"RDesk",
                    MB_OK | MB_ICONERROR);
        return 1;
    }

    /* Tamanho da janela calculado para a área cliente desejada no DPI atual. */
    HWND hwnd = CreateWindowExW(0, MAIN_CLASS, L"RDesk",
                                WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
                                CW_USEDEFAULT, CW_USEDEFAULT, 100, 100, NULL, NULL, inst, NULL);
    if (hwnd == NULL) {
        return 1;
    }
    RECT r = { 0, 0, scale_px(hwnd, 532), scale_px(hwnd, 248) };
    AdjustWindowRectExForDpi(&r, WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX, FALSE, 0,
                             GetDpiForWindow(hwnd));
    SetWindowPos(hwnd, NULL, 0, 0, r.right - r.left, r.bottom - r.top, SWP_NOMOVE | SWP_NOZORDER);

    rd_host_callbacks cb = { .consent = on_host_consent, .event = on_host_event, .user = NULL };
    rd_err err = rd_host_start(RD_DEFAULT_PORT, g_app.identity, &cb, &g_app.host);
    if (err == RD_OK) {
        main_set_status(L"Aguardando conexões.\nVocê sempre precisará aceitar cada pedido.");
    } else if (err == RD_ERR_BUSY) {
        main_set_status(L"A porta 47070 já está em uso (outro RDesk aberto?).\n"
                        L"Este PC não receberá conexões; ainda é possível controlar outros.");
    } else {
        main_set_status(L"Não foi possível receber conexões neste PC.");
    }

    ShowWindow(hwnd, show);
    UpdateWindow(hwnd);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        /* IsDialogMessage dá Tab/Enter na janela principal; o viewer recebe
         * as teclas cruas para repassar ao host. */
        if (GetAncestor(msg.hwnd, GA_ROOT) == g_app.main && IsDialogMessageW(g_app.main, &msg)) {
            continue;
        }
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    /* Host e viewers já pararam (WM_DESTROY): ninguém mais usa a identidade. */
    rd_identity_destroy(&g_app.identity);
    rd_crypto_cleanup();
    rd_net_cleanup();
    return (int)msg.wParam;
}
