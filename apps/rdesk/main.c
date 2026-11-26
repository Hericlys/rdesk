/*
 * rdesk.exe: interface Win32 do RDesk (0.4: várias telas + acesso não supervisionado).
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
#include <shellapi.h>   /* bandeja (NIN_*) e CommandLineToArgvW; fora do WIN32_LEAN_AND_MEAN */
#include <windowsx.h>

#include "resource.h"
#include "tray.h"
#include "rd/base/err.h"
#include "rd/crypto/crypto.h"
#include "rd/crypto/identity.h"
#include "rd/crypto/password.h"
#include "rd/platform/fs.h"
#include "rd/platform/net.h"
#include "rd/proto/proto.h"
#include "rd/session/host.h"
#include "rd/session/viewer.h"
#include "rd/trust/known_hosts.h"

#define WM_APP_HOST_EVENT   (WM_APP + 1)
#define WM_APP_VIEWER_EVENT (WM_APP + 2)
#define WM_APP_VERIFY       (WM_APP + 3)   /* rede -> UI: confirmar o ID (lParam = verify_req*) */
#define WM_APP_TRAY         (WM_APP + 4)   /* eventos do ícone da bandeja */
#define WM_APP_SHOW         (WM_APP + 5)   /* 2ª instância pediu: "mostre a janela" */

enum {
    ID_EDIT_IP = 101, ID_BTN_CONNECT, ID_BTN_END, ID_EDIT_CONN_PW, ID_CHK_UNATTENDED, ID_BTN_SETPW,
    ID_CHK_AUTOSTART, ID_TRAY_OPEN, ID_TRAY_END, ID_TRAY_EXIT,
    ID_MON_FIRST = 1000   /* menu "Telas" do viewer: ID_MON_FIRST + índice */
};

/* Valor em HKCU\...\Run: o Windows abre o RDesk (já na bandeja) ao entrar. */
static const wchar_t AUTOSTART_KEY[] = L"Software\\Microsoft\\Windows\\CurrentVersion\\Run";
static const wchar_t AUTOSTART_VALUE[] = L"RDesk";
/* Mutex nomeado por sessão do Windows ("Local\"): garante uma instância por usuário logado. */
static const wchar_t SINGLE_INSTANCE_MUTEX[] = L"Local\\RDesk.SingleInstance";

static const wchar_t MAIN_CLASS[] = L"RDeskMain";
static const wchar_t VIEWER_CLASS[] = L"RDeskViewer";

/* Estado da janela principal: tocado SOMENTE pela thread da UI, exceto os
 * campos marcados como "só leitura depois do WinMain" (escritos antes de
 * qualquer thread de rede existir e nunca mais alterados). */
typedef struct app_state {
    HINSTANCE inst;
    HWND main;                       /* só leitura depois do WM_CREATE */
    HWND lbl_id, lbl_ips, lbl_status, btn_end, edit_ip, edit_pw, btn_connect, lbl_footer;
    HWND chk_ua, btn_setpw, lbl_ua, chk_autostart;
    HFONT font, font_id;
    rd_host *host;
    bool session_active;
    bool tray_hint_shown;            /* avisou uma vez que fechar = ir para a bandeja */
    bool exiting;                    /* "Sair" do menu: aí sim fecha de verdade */
    UINT msg_taskbar_created;        /* Explorer reiniciou: recolocar o ícone */
    rd_identity *identity;           /* só leitura depois do WinMain */
    char my_id[RD_ID_STR_SIZE];      /* só leitura depois do WinMain */
    char known_hosts_path[RD_PATH_MAX];   /* idem */
    char ua_path[RD_PATH_MAX];            /* idem: config do acesso não supervisionado */
} app_state;

static app_state g_app;

/* Protege o arquivo de hosts confiáveis: duas janelas de viewer podem
 * confirmar IDs ao mesmo tempo, cada uma na sua thread de rede. */
static SRWLOCK g_trust_lock = SRWLOCK_INIT;

/* Acesso não supervisionado: escrito pela UI (configuração), lido pela thread
 * do host (callback de senha). O lock cobre só a CÓPIA dos campos; o PBKDF2
 * (lento) roda fora dele. Padrão: DESLIGADO (regra do projeto). */
typedef struct unattended_cfg {
    bool enabled;
    bool has_password;
    rd_password_record rec;
} unattended_cfg;

static SRWLOCK g_ua_lock = SRWLOCK_INIT;
static unattended_cfg g_ua;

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

/* Thread do HOST: confere a senha do acesso não supervisionado. */
static rd_auth_status on_host_auth(void *user, const char *password)
{
    (void)user;
    AcquireSRWLockShared(&g_ua_lock);
    unattended_cfg cfg = g_ua;   /* cópia: o hash lento roda fora do lock */
    ReleaseSRWLockShared(&g_ua_lock);
    if (!cfg.enabled || !cfg.has_password) {
        return RD_AUTH_DISABLED;
    }
    return rd_password_verify(&cfg.rec, password) ? RD_AUTH_OK : RD_AUTH_WRONG;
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
    PHASE_AUTH,             /* senha enviada: o outro PC está conferindo */
    PHASE_AWAITING_PEER,    /* pedido enviado: esperando o "sim" no outro PC */
    PHASE_AWAITING_PEER_NOUA, /* idem, mas a senha foi ignorada (não supervisionado desligado lá) */
    PHASE_COUNT_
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
    HMENU menu_screens;  /* submenu "Telas" (só a thread da UI) */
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
    case RD_ERR_AUTH:
        return L"Senha incorreta.\n\nConfira a senha do acesso não supervisionado definida "
               L"no outro computador.";
    case RD_ERR_LOCKED:
        return L"Muitas tentativas com senha errada: o outro computador bloqueou o acesso "
               L"por senha temporariamente.\n\nAguarde alguns minutos e tente de novo.";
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
            [PHASE_AUTH] = L"Conferindo a senha no outro computador…",
            [PHASE_AWAITING_PEER] = L"Pedido enviado.\n\nAguardando a pessoa no outro computador "
                                    L"clicar em \"Sim\" no RDesk dela.",
            [PHASE_AWAITING_PEER_NOUA] =
                L"A senha não foi usada: o acesso não supervisionado está DESLIGADO no outro "
                L"computador.\n\nAguardando a pessoa de lá clicar em \"Sim\" no RDesk dela.",
        };
        _Static_assert(sizeof TEXT / sizeof TEXT[0] == PHASE_COUNT_, "um texto para cada etapa");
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

/*
 * Menu "Telas" do viewer: um item por monitor do outro computador, com a tela
 * transmitida marcada. Recriado sempre que a lista chega (monitor plugado,
 * troca feita). Fica na barra de menu da janela, visível e a um clique.
 */
static void viewer_update_screens_menu(HWND hwnd, viewer_win *vw)
{
    rd_msg_monitors m;
    if (vw->v == NULL || !rd_viewer_get_monitors(vw->v, &m)) {
        return;
    }
    HMENU bar = GetMenu(hwnd);
    if (bar == NULL) {
        bar = CreateMenu();
        vw->menu_screens = CreatePopupMenu();
        AppendMenuW(bar, MF_POPUP, (UINT_PTR)vw->menu_screens, L"&Telas");
        SetMenu(hwnd, bar);   /* a janela passa a ser dona do menu (destruído com ela) */
    }
    while (GetMenuItemCount(vw->menu_screens) > 0) {
        DeleteMenu(vw->menu_screens, 0, MF_BYPOSITION);
    }
    for (uint8_t i = 0; i < m.count; i++) {
        wchar_t item[96];
        swprintf(item, sizeof item / sizeof item[0], L"Tela %u  —  %u × %u%ls", (unsigned)i + 1,
                 (unsigned)m.mon[i].w, (unsigned)m.mon[i].h, m.mon[i].primary ? L"  (principal)" : L"");
        AppendMenuW(vw->menu_screens, MF_STRING | (i == m.current ? MF_CHECKED : 0u),
                    ID_MON_FIRST + i, item);
    }
    DrawMenuBar(hwnd);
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
    case WM_COMMAND:
        if (LOWORD(wp) >= ID_MON_FIRST && LOWORD(wp) < ID_MON_FIRST + RD_MAX_MONITORS && vw->v != NULL) {
            rd_viewer_select_monitor(vw->v, (uint8_t)(LOWORD(wp) - ID_MON_FIRST));
            return 0;
        }
        break;
    case WM_APP_VIEWER_EVENT: {
        rd_viewer_event ev = (rd_viewer_event)wp;
        rd_err err = (rd_err)lp;
        if (ev == RD_VIEWER_AUTHENTICATING) {
            vw->phase = PHASE_AUTH;
            InvalidateRect(hwnd, NULL, FALSE);
        } else if (ev == RD_VIEWER_AWAITING_CONSENT) {
            vw->phase = err == RD_ERR_DENIED ? PHASE_AWAITING_PEER_NOUA : PHASE_AWAITING_PEER;
            InvalidateRect(hwnd, NULL, FALSE);
        } else if (ev == RD_VIEWER_MONITORS) {
            viewer_update_screens_menu(hwnd, vw);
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

/* password: senha do acesso não supervisionado do outro PC ("" = pedir aceite). */
static void viewer_open(const wchar_t *target, const wchar_t *password)
{
    char host8[256];
    if (WideCharToMultiByte(CP_UTF8, 0, target, -1, host8, sizeof host8, NULL, NULL) == 0) {
        MessageBoxW(g_app.main, L"Endereço inválido.", L"RDesk", MB_OK | MB_ICONWARNING);
        return;
    }
    char pw8[RD_MAX_PASSWORD + 1] = "";
    if (password[0] != L'\0' &&
        WideCharToMultiByte(CP_UTF8, 0, password, -1, pw8, sizeof pw8, NULL, NULL) == 0) {
        MessageBoxW(g_app.main, L"Senha longa demais.", L"RDesk", MB_OK | MB_ICONWARNING);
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
    rd_err err = rd_viewer_start(host8, RD_DEFAULT_PORT, g_app.identity, pw8, &cb, &vw->v);
    SecureZeroMemory(pw8, sizeof pw8);   /* o viewer tem a própria cópia (e a apaga ao enviar) */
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

    make_control(hwnd, L"STATIC", L"ACESSO NÃO SUPERVISIONADO (entrar neste PC com senha)", 0,
                 16, 138, 500, 20, 0);
    g_app.chk_ua = make_control(hwnd, L"BUTTON", L"Permitir acesso com senha, sem precisar aceitar",
                                WS_TABSTOP | BS_AUTOCHECKBOX, 16, 160, 360, 24, ID_CHK_UNATTENDED);
    g_app.btn_setpw = make_control(hwnd, L"BUTTON", L"Definir senha…", WS_TABSTOP,
                                   384, 158, 132, 28, ID_BTN_SETPW);
    g_app.lbl_ua = make_control(hwnd, L"STATIC", L"", 0, 34, 186, 480, 20, 0);

    make_control(hwnd, L"STATIC", L"CONTROLAR OUTRO COMPUTADOR", 0, 16, 220, 480, 20, 0);
    make_control(hwnd, L"STATIC", L"IP do outro PC:", 0, 16, 248, 110, 20, 0);
    g_app.edit_ip = make_control(hwnd, L"EDIT", L"", WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL,
                                 128, 245, 248, 26, ID_EDIT_IP);
    g_app.btn_connect = make_control(hwnd, L"BUTTON", L"Conectar", WS_TABSTOP | BS_DEFPUSHBUTTON,
                                     384, 244, 132, 28, ID_BTN_CONNECT);
    SendMessageW(g_app.edit_ip, EM_SETCUEBANNER, TRUE, (LPARAM)L"ex.: 192.168.1.20");
    make_control(hwnd, L"STATIC", L"Senha (opcional):", 0, 16, 282, 110, 20, 0);
    g_app.edit_pw = make_control(hwnd, L"EDIT", L"", WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL | ES_PASSWORD,
                                 128, 279, 248, 26, ID_EDIT_CONN_PW);
    SendMessageW(g_app.edit_pw, EM_SETCUEBANNER, TRUE, (LPARAM)L"vazio = pedir para aceitarem");

    g_app.chk_autostart = make_control(hwnd, L"BUTTON",
        L"Iniciar com o Windows (minimizado na bandeja, perto do relógio)",
        WS_TABSTOP | BS_AUTOCHECKBOX, 16, 316, 500, 24, ID_CHK_AUTOSTART);

    g_app.lbl_footer = make_control(hwnd, L"STATIC",
        L"Fechar a janela deixa o RDesk na bandeja. Conexão criptografada (TLS 1.3).",
        0, 16, 348, 500, 20, 0);
}

/* --- Iniciar com o Windows ----------------------------------------------------
 * Entrada no HKCU\...\Run (só deste usuário, sem precisar de administrador),
 * com "--tray" para abrir direto na bandeja. Desligado por padrão. */

static bool autostart_command(wchar_t *out, size_t cap)
{
    wchar_t exe[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, exe, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) {
        return false;
    }
    /* Aspas: o caminho pode ter espaços ("C:\Program Files\..."). */
    return swprintf(out, cap, L"\"%ls\" --tray", exe) > 0;
}

static bool autostart_enabled(void)
{
    wchar_t current[MAX_PATH + 16], expected[MAX_PATH + 16];
    DWORD size = sizeof current;
    if (!autostart_command(expected, sizeof expected / sizeof expected[0]) ||
        RegGetValueW(HKEY_CURRENT_USER, AUTOSTART_KEY, AUTOSTART_VALUE, RRF_RT_REG_SZ, NULL,
                     current, &size) != ERROR_SUCCESS) {
        return false;
    }
    /* Só conta como ligado se aponta para ESTE exe (a pasta pode ter mudado). */
    return _wcsicmp(current, expected) == 0;
}

static bool autostart_set(bool on)
{
    HKEY key;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, AUTOSTART_KEY, 0, KEY_SET_VALUE, &key) != ERROR_SUCCESS) {
        return false;
    }
    LSTATUS st;
    if (on) {
        wchar_t cmd[MAX_PATH + 16];
        st = autostart_command(cmd, sizeof cmd / sizeof cmd[0])
                 ? RegSetValueExW(key, AUTOSTART_VALUE, 0, REG_SZ, (const BYTE *)cmd,
                                  (DWORD)((wcslen(cmd) + 1) * sizeof(wchar_t)))
                 : ERROR_INVALID_DATA;
    } else {
        st = RegDeleteValueW(key, AUTOSTART_VALUE);
        if (st == ERROR_FILE_NOT_FOUND) {
            st = ERROR_SUCCESS;
        }
    }
    RegCloseKey(key);
    return st == ERROR_SUCCESS;
}

/* --- Janela principal <-> bandeja -------------------------------------------- */

static void main_show(bool activate)
{
    ShowWindow(g_app.main, activate ? SW_RESTORE : SW_SHOWNOACTIVATE);
    if (activate) {
        SetForegroundWindow(g_app.main);
    }
}

/* Esconde na bandeja (fechar/minimizar). Avisa na primeira vez, senão a
 * pessoa acha que o programa fechou e não entende por que o PC aceita conexões. */
static void main_hide_to_tray(void)
{
    ShowWindow(g_app.main, SW_HIDE);
    if (!g_app.tray_hint_shown) {
        g_app.tray_hint_shown = true;
        tray_notify(L"O RDesk continua rodando",
                    L"Ele fica aqui na bandeja e continua recebendo conexões. "
                    L"Para fechar de vez: botão direito no ícone > Sair.", false);
    }
}

static void main_tray_menu(int x, int y)
{
    HMENU menu = CreatePopupMenu();
    AppendMenuW(menu, MF_STRING | MF_DEFAULT, ID_TRAY_OPEN, L"Abrir o RDesk");
    AppendMenuW(menu, MF_STRING | (g_app.session_active ? 0u : MF_GRAYED), ID_TRAY_END,
                L"Encerrar sessão");
    AppendMenuW(menu, MF_SEPARATOR, 0, NULL);
    AppendMenuW(menu, MF_STRING, ID_TRAY_EXIT, L"Sair");
    /* Truque documentado: sem o SetForegroundWindow o menu não fecha ao
     * clicar fora; o WM_NULL depois evita que ele reabra sozinho. */
    SetForegroundWindow(g_app.main);
    TrackPopupMenu(menu, TPM_RIGHTBUTTON | TPM_BOTTOMALIGN, x, y, 0, g_app.main, NULL);
    PostMessageW(g_app.main, WM_NULL, 0, 0);
    DestroyMenu(menu);
}

static void main_exit(void)
{
    if (g_app.session_active &&
        MessageBoxW(g_app.main, L"Há uma sessão ativa: alguém está controlando este PC.\n\n"
                    L"Sair encerra a sessão e o RDesk para de receber conexões. Sair mesmo assim?",
                    L"RDesk", MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES) {
        return;
    }
    g_app.exiting = true;
    DestroyWindow(g_app.main);
}

/* Reflete a configuração do acesso não supervisionado nos controles. */
static void main_update_ua_controls(void)
{
    AcquireSRWLockShared(&g_ua_lock);
    bool enabled = g_ua.enabled, has = g_ua.has_password;
    ReleaseSRWLockShared(&g_ua_lock);
    Button_SetCheck(g_app.chk_ua, enabled ? BST_CHECKED : BST_UNCHECKED);
    SetWindowTextW(g_app.lbl_ua,
        !has ? L"Senha: não definida (defina uma para poder ligar)."
             : enabled ? L"LIGADO: quem souber a senha entra sem você aceitar (o aviso vermelho aparece)."
                       : L"Desligado. Senha definida.");
    InvalidateRect(g_app.lbl_ua, NULL, TRUE);
}

/* Grava a configuração (DPAPI). Chamado só na thread da UI. */
static bool ua_save(void)
{
    AcquireSRWLockShared(&g_ua_lock);
    unattended_cfg cfg = g_ua;
    ReleaseSRWLockShared(&g_ua_lock);
    if (!cfg.has_password) {
        return true;
    }
    if (rd_unattended_save(g_app.ua_path, cfg.enabled, &cfg.rec) != RD_OK) {
        MessageBoxW(g_app.main, L"Não foi possível salvar a configuração do acesso não supervisionado.",
                    L"RDesk", MB_OK | MB_ICONERROR);
        return false;
    }
    return true;
}

/* --- Diálogo "Definir senha" ----------------------------------------------- */

static INT_PTR CALLBACK pw_dialog_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)lp;
    if (msg == WM_INITDIALOG) {
        SendDlgItemMessageW(dlg, IDC_PW1, EM_LIMITTEXT, RD_MAX_PASSWORD / 4, 0);  /* UTF-8 até 4 B/char */
        SendDlgItemMessageW(dlg, IDC_PW2, EM_LIMITTEXT, RD_MAX_PASSWORD / 4, 0);
        return TRUE;
    }
    if (msg != WM_COMMAND) {
        return FALSE;
    }
    if (LOWORD(wp) == IDCANCEL) {
        EndDialog(dlg, IDCANCEL);
        return TRUE;
    }
    if (LOWORD(wp) != IDOK) {
        return FALSE;
    }
    wchar_t a[64], b[64];
    GetDlgItemTextW(dlg, IDC_PW1, a, 64);
    GetDlgItemTextW(dlg, IDC_PW2, b, 64);
    char pw8[RD_MAX_PASSWORD + 1];
    int n = WideCharToMultiByte(CP_UTF8, 0, a, -1, pw8, sizeof pw8, NULL, NULL);
    const wchar_t *problem = NULL;
    if (wcscmp(a, b) != 0) {
        problem = L"As duas senhas não são iguais.";
    } else if (n <= 0 || (size_t)(n - 1) < RD_PW_MIN_LEN) {
        problem = L"Use pelo menos 8 caracteres.";
    }
    if (problem == NULL) {
        /* PBKDF2 com 600k iterações: ~0,5 s. Cursor de espera enquanto calcula. */
        HCURSOR old = SetCursor(LoadCursorW(NULL, IDC_WAIT));
        rd_password_record rec;
        rd_err err = rd_password_record_make(pw8, RD_PW_ITERATIONS, &rec);
        SetCursor(old);
        if (err != RD_OK) {
            problem = L"Falha ao proteger a senha.";
        } else {
            AcquireSRWLockExclusive(&g_ua_lock);
            g_ua.rec = rec;
            g_ua.has_password = true;
            ReleaseSRWLockExclusive(&g_ua_lock);
            SecureZeroMemory(&rec, sizeof rec);
        }
    }
    SecureZeroMemory(a, sizeof a);
    SecureZeroMemory(b, sizeof b);
    SecureZeroMemory(pw8, sizeof pw8);
    if (problem != NULL) {
        MessageBoxW(dlg, problem, L"RDesk", MB_OK | MB_ICONWARNING);
        return TRUE;
    }
    EndDialog(dlg, IDOK);
    return TRUE;
}

static void main_set_password(void)
{
    if (DialogBoxParamW(g_app.inst, MAKEINTRESOURCEW(IDD_PASSWORD), g_app.main, pw_dialog_proc, 0) == IDOK) {
        ua_save();
        main_update_ua_controls();
        MessageBoxW(g_app.main, L"Senha definida. Marque \"Permitir acesso com senha\" para ligar o "
                    L"acesso não supervisionado.", L"RDesk", MB_OK | MB_ICONINFORMATION);
    }
}

static void main_toggle_unattended(void)
{
    bool want = Button_GetCheck(g_app.chk_ua) == BST_CHECKED;
    AcquireSRWLockShared(&g_ua_lock);
    bool has = g_ua.has_password;
    ReleaseSRWLockShared(&g_ua_lock);
    if (want && !has) {
        main_set_password();   /* precisa de senha antes de ligar */
        AcquireSRWLockShared(&g_ua_lock);
        has = g_ua.has_password;
        ReleaseSRWLockShared(&g_ua_lock);
        if (!has) {
            want = false;
        }
    }
    if (want && MessageBoxW(g_app.main,
            L"Ligar o acesso não supervisionado?\n\nQualquer pessoa que souber a senha poderá "
            L"controlar este computador SEM você aceitar (o aviso vermelho de sessão continua "
            L"aparecendo). Só funciona com o RDesk aberto.",
            L"RDesk", MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES) {
        want = false;
    }
    AcquireSRWLockExclusive(&g_ua_lock);
    g_ua.enabled = want && g_ua.has_password;
    ReleaseSRWLockExclusive(&g_ua_lock);
    ua_save();
    main_update_ua_controls();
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
    case RD_HOST_SESSION_STARTED_UNATTENDED:
        g_app.session_active = true;
        swprintf(text, sizeof text / sizeof text[0],
                 L"● ESTE PC ESTÁ SENDO CONTROLADO por %ls\n   (ID %ls)%ls", n->peer, n->peer_id,
                 n->ev == RD_HOST_SESSION_STARTED_UNATTENDED ? L" — entrou COM SENHA" : L"");
        main_set_status(text);
        EnableWindow(g_app.btn_end, TRUE);
        SetWindowTextW(g_app.main, L"RDesk — EM SESSÃO (sendo controlado)");
        /* Indicador visível (regra do projeto): mesmo escondido na bandeja, a
         * janela VOLTA a aparecer (sem roubar o foco de quem está digitando),
         * o ícone fica vermelho e o Windows mostra uma notificação. */
        main_show(false);
        FlashWindow(g_app.main, TRUE);
        tray_set_session(true, L"RDesk — ESTE PC ESTÁ SENDO CONTROLADO");
        {
            wchar_t note[160];
            swprintf(note, sizeof note / sizeof note[0], L"%ls (ID %ls)%ls", n->peer, n->peer_id,
                     n->ev == RD_HOST_SESSION_STARTED_UNATTENDED ? L" entrou com a senha." : L"");
            tray_notify(L"Este PC está sendo controlado", note, true);
        }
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
        tray_set_session(false, L"RDesk — aguardando conexões");
        tray_notify(L"Sessão encerrada", L"Ninguém está mais controlando este PC.", false);
        break;
    }
    case RD_HOST_REJECTED:
        swprintf(text, sizeof text / sizeof text[0],
                 L"Pedido de %ls recusado.\nAguardando conexões.", n->peer);
        main_set_status(text);
        break;
    case RD_HOST_AUTH_FAILED:
        /* Transparência: o dono do PC vê que alguém tentou a senha. */
        swprintf(text, sizeof text / sizeof text[0],
                 n->err == RD_ERR_LOCKED
                     ? L"Tentativa de %ls BLOQUEADA (muitas senhas erradas).\nAguardando conexões."
                     : L"%ls tentou entrar com senha ERRADA.\nAguardando conexões.", n->peer);
        main_set_status(text);
        FlashWindow(g_app.main, TRUE);
        tray_notify(L"Tentativa de acesso com senha errada", text, true);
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
        if (tray_init(hwnd, WM_APP_TRAY)) {
            SendMessageW(hwnd, WM_SETICON, ICON_BIG, (LPARAM)tray_app_icon(true));
            SendMessageW(hwnd, WM_SETICON, ICON_SMALL, (LPARAM)tray_app_icon(false));
        }
        Button_SetCheck(g_app.chk_autostart, autostart_enabled() ? BST_CHECKED : BST_UNCHECKED);
        return 0;
    case WM_CLOSE:
        if (!g_app.exiting) {
            main_hide_to_tray();   /* o "X" esconde; sair de verdade é pelo menu da bandeja */
            return 0;
        }
        break;
    case WM_SIZE:
        if (wp == SIZE_MINIMIZED) {
            main_hide_to_tray();   /* minimizar também vai para a bandeja (não ocupa a barra) */
        }
        return 0;
    case WM_APP_SHOW:
        main_show(true);
        return 0;
    case WM_APP_TRAY:
        switch (LOWORD(lp)) {
        case NIN_SELECT:       /* clique esquerdo (versão 4) */
        case NIN_KEYSELECT:    /* Enter/espaço no ícone pelo teclado */
        case WM_LBUTTONDBLCLK:
            main_show(true);
            break;
        case WM_CONTEXTMENU:   /* botão direito: wParam traz a posição */
            main_tray_menu(GET_X_LPARAM(wp), GET_Y_LPARAM(wp));
            break;
        default:
            break;
        }
        return 0;
    case WM_COMMAND:
        if (LOWORD(wp) == ID_TRAY_OPEN) {
            main_show(true);
            return 0;
        }
        if (LOWORD(wp) == ID_TRAY_END) {
            if (g_app.host != NULL) {
                rd_host_end_session(g_app.host);
            }
            return 0;
        }
        if (LOWORD(wp) == ID_TRAY_EXIT) {
            main_exit();
            return 0;
        }
        if (LOWORD(wp) == ID_CHK_AUTOSTART && HIWORD(wp) == BN_CLICKED) {
            bool want = Button_GetCheck(g_app.chk_autostart) == BST_CHECKED;
            if (!autostart_set(want)) {
                MessageBoxW(hwnd, L"Não foi possível alterar a inicialização com o Windows.",
                            L"RDesk", MB_OK | MB_ICONERROR);
            }
            Button_SetCheck(g_app.chk_autostart, autostart_enabled() ? BST_CHECKED : BST_UNCHECKED);
            return 0;
        }
        if (LOWORD(wp) == ID_BTN_CONNECT || LOWORD(wp) == IDOK) {   /* IDOK = Enter */
            wchar_t ip[128], pw[64];
            GetWindowTextW(g_app.edit_ip, ip, 128);
            GetWindowTextW(g_app.edit_pw, pw, 64);
            if (ip[0] == L'\0') {
                MessageBoxW(hwnd, L"Digite o IP do outro computador.", L"RDesk", MB_OK | MB_ICONINFORMATION);
            } else {
                viewer_open(ip, pw);
            }
            SecureZeroMemory(pw, sizeof pw);
        } else if (LOWORD(wp) == ID_BTN_END && g_app.host != NULL) {
            rd_host_end_session(g_app.host);
        } else if (LOWORD(wp) == ID_CHK_UNATTENDED && HIWORD(wp) == BN_CLICKED) {
            main_toggle_unattended();
        } else if (LOWORD(wp) == ID_BTN_SETPW) {
            main_set_password();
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
        } else if ((HWND)lp == g_app.lbl_ua) {
            AcquireSRWLockShared(&g_ua_lock);
            bool on = g_ua.enabled;
            ReleaseSRWLockShared(&g_ua_lock);
            SetTextColor(hdc, on ? RGB(180, 90, 0) : RGB(110, 110, 110));   /* laranja = ligado */
        }
        return (LRESULT)GetSysColorBrush(COLOR_WINDOW);
    }
    case WM_DESTROY:
        rd_host_stop(&g_app.host);   /* para o host antes de a janela sumir */
        EnumThreadWindows(GetCurrentThreadId(), close_viewer_cb, 0);
        tray_destroy();
        DeleteObject(g_app.font);
        g_app.font = NULL;
        DeleteObject(g_app.font_id);
        g_app.font_id = NULL;
        PostQuitMessage(0);
        return 0;
    default:
        /* Explorer reiniciou (travou, atualização...): o ícone sumiu, recoloca. */
        if (msg == g_app.msg_taskbar_created && msg != 0) {
            tray_readd();
            return 0;
        }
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

    /* Acesso não supervisionado: sem arquivo (ou arquivo ilegível) = DESLIGADO. */
    snprintf(g_app.ua_path, sizeof g_app.ua_path, "%s\\unattended.bin", dir);
    bool enabled = false;
    rd_password_record rec;
    if (rd_unattended_load(g_app.ua_path, &enabled, &rec) == RD_OK) {
        g_ua.enabled = enabled;   /* nenhuma outra thread existe ainda: sem lock */
        g_ua.has_password = true;
        g_ua.rec = rec;
    }
    return true;
}

/* Procura um argumento de linha de comando exato (ex.: "--tray"). */
static bool has_arg(const wchar_t *name)
{
    int argc = 0;
    LPWSTR *argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    bool found = false;
    for (int i = 1; argv != NULL && i < argc && !found; i++) {
        found = _wcsicmp(argv[i], name) == 0;
    }
    LocalFree(argv);
    return found;
}

int WINAPI WinMain(HINSTANCE inst, HINSTANCE prev, LPSTR cmdline, int show)
{
    (void)prev;
    (void)cmdline;
    g_app.inst = inst;
    const bool start_in_tray = has_arg(L"--tray");   /* usado pela inicialização com o Windows */

    /*
     * Uma instância por usuário: abrir o RDesk de novo (ou o Windows abrir no
     * login) só traz a janela que já está rodando na bandeja, em vez de criar
     * uma segunda que daria "porta em uso". "--multi" desliga isso (teste num
     * PC só, com duas janelas). O mutex vive até o processo terminar.
     */
    HANDLE single = NULL;
    if (!has_arg(L"--multi")) {
        single = CreateMutexW(NULL, FALSE, SINGLE_INSTANCE_MUTEX);
        if (single != NULL && GetLastError() == ERROR_ALREADY_EXISTS) {
            HWND other = FindWindowW(MAIN_CLASS, NULL);
            if (other != NULL && !start_in_tray) {
                AllowSetForegroundWindow(ASFW_ANY);
                PostMessageW(other, WM_APP_SHOW, 0, 0);
            }
            CloseHandle(single);
            return 0;
        }
    }
    g_app.msg_taskbar_created = RegisterWindowMessageW(L"TaskbarCreated");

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
    RECT r = { 0, 0, scale_px(hwnd, 532), scale_px(hwnd, 378) };
    AdjustWindowRectExForDpi(&r, WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX, FALSE, 0,
                             GetDpiForWindow(hwnd));
    SetWindowPos(hwnd, NULL, 0, 0, r.right - r.left, r.bottom - r.top, SWP_NOMOVE | SWP_NOZORDER);

    rd_host_callbacks cb = { .consent = on_host_consent, .event = on_host_event,
                             .auth = on_host_auth, .user = NULL };
    rd_err err = rd_host_start(RD_DEFAULT_PORT, g_app.identity, &cb, &g_app.host);
    if (err == RD_OK) {
        main_set_status(L"Aguardando conexões.");
    } else if (err == RD_ERR_BUSY) {
        main_set_status(L"A porta 47070 já está em uso (outro RDesk aberto?).\n"
                        L"Este PC não receberá conexões; ainda é possível controlar outros.");
    } else {
        main_set_status(L"Não foi possível receber conexões neste PC.");
    }

    main_update_ua_controls();
    if (start_in_tray) {
        g_app.tray_hint_shown = true;   /* abriu sozinho no login: sem balão a cada boot */
    } else {
        ShowWindow(hwnd, show);
        UpdateWindow(hwnd);
    }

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
    if (single != NULL) {
        CloseHandle(single);
    }
    return (int)msg.wParam;
}
