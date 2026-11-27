/*
 * rdesk.exe: interface Win32 do RDesk (0.7: conexão pelo ID via servidor).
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
#include <dwmapi.h>     /* cor da barra de título */
#include <shellapi.h>   /* bandeja (NIN_*) e CommandLineToArgvW; fora do WIN32_LEAN_AND_MEAN */
#include <uxtheme.h>    /* SetWindowTheme (barra de rolagem moderna na lista) */
#include <windowsx.h>

/* DWMWA_CAPTION_COLOR (Windows 11). Definido aqui porque headers mais antigos
 * não têm a constante; no Windows 10 a chamada só falha, sem efeito. */
enum { RD_DWMWA_CAPTION_COLOR = 35 };

#include <time.h>

#include "resource.h"
#include "tray.h"
#include "ui.h"
#include "rd/base/err.h"
#include "rd/history/recent.h"
#include "rd/proto/relay.h"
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
    ID_LIST_RECENT, ID_BTN_COPY, ID_RECENT_CONNECT, ID_RECENT_RENAME, ID_RECENT_REMOVE, ID_BTN_SERVER,
    ID_MON_FIRST = 1000   /* menu "Telas" do viewer: ID_MON_FIRST + índice */
};

enum {
    TIMER_COPIED = 1,     /* apaga o aviso "ID copiado" */
    TIMER_RECENT = 2      /* atualiza "há 5 min" na lista de recentes */
};

static void recent_record(const wchar_t *host, const char *id);   /* janela principal */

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
/* Situação do "receber conexões", mostrada na caixa colorida da esquerda. */
typedef enum status_kind {
    ST_READY,     /* verde: aguardando conexões */
    ST_WARN,      /* amarelo: porta em uso, senha errada recebida... */
    ST_OFF,       /* cinza: não recebe conexões */
    ST_SESSION    /* vermelho: ESTE PC ESTÁ SENDO CONTROLADO */
} status_kind;

/* Situação do plantão no servidor de encontro (rodapé da coluna esquerda). */
typedef enum relay_state {
    RELAY_UNSET,        /* nenhum servidor configurado: só rede local */
    RELAY_CONNECTING,   /* configurado, ainda sem resposta */
    RELAY_ONLINE,       /* cadastrado: alcançável pelo ID */
    RELAY_OFFLINE       /* caiu ou não conecta; o agente tenta de novo sozinho */
} relay_state;

/* Posições dos elementos (pixels já escalados pelo DPI). Calculadas num lugar
 * só (main_layout) e usadas tanto para mover os controles quanto para pintar:
 * assim desenho e controles nunca ficam desalinhados. */
typedef struct main_layout_rects {
    RECT card_me, card_conn, card_recent;
    RECT id_text, ips_text, status_box, status_title, status_detail;
    RECT ua_title, ua_text, auto_title, auto_text, footer;
    RECT conn_title, conn_sub, frame_ip, frame_pw, recent_title, recent_hint, list;
    int div1_y, div2_y;
} main_layout_rects;

typedef struct app_state {
    HINSTANCE inst;
    HWND main;                       /* só leitura depois do WM_CREATE */
    HWND edit_ip, edit_pw, btn_connect, list_recent, btn_copy, btn_end;
    HWND tog_ua, btn_setpw, tog_autostart;
    ui_fonts fonts;
    HBRUSH br_card;                  /* fundo branco das caixas de texto */
    main_layout_rects lay;
    status_kind st_kind;
    wchar_t st_title[96], st_detail[300], ua_text[160], ips[256];
    bool id_copied;                  /* mostra "ID copiado" por alguns segundos */
    rd_recent_list recent;           /* conexões recentes (só a thread da UI) */
    char recent_path[RD_PATH_MAX];   /* só leitura depois do WinMain */
    /* Servidor de encontro (M4). Só a thread da UI lê/escreve. relay_host
     * vazio = só rede local. */
    HWND btn_server;
    char server_path[RD_PATH_MAX];
    char relay_host[256];
    uint16_t relay_port;
    relay_state relay;
    rd_err relay_err;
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
    PHASE_RELAY,            /* via servidor: esperando o outro PC atender */
    PHASE_COUNT_
} viewer_phase;

typedef struct viewer_win {
    HWND hwnd;           /* escrito antes do rd_viewer_start; só leitura depois */
    rd_viewer *v;
    wchar_t target[128]; /* IP/nome, ou o ID canônico quando via servidor */
    bool via_relay;      /* escrito antes do rd_viewer_start; só leitura depois */
    RECT dst;            /* onde a imagem foi desenhada (para mapear o mouse) */
    uint32_t src_w, src_h;
    bool codec_shown;
    viewer_phase phase;  /* só a thread da UI */
    atomic_bool closing; /* a janela está fechando: a rede para de esperar a UI */
    HMENU menu_screens;  /* submenu "Telas" (só a thread da UI) */
    /* ID do outro PC: escrito pela thread de rede no on_viewer_verify, lido
     * pela UI só depois do evento CONNECTED. O PostMessage desse evento vem
     * DEPOIS da escrita, e PostMessage/GetMessage passam por um lock do
     * Windows: isso garante que a UI enxerga o valor completo. */
    char peer_id[RD_ID_STR_SIZE];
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
    rd_fp_to_id(fp, vw->peer_id);   /* para a lista de conexões recentes */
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

/* Erros da conexão pela internet (via servidor): mesmos códigos, outro
 * significado. Ex.: UNREACHABLE aqui é o SERVIDOR que não respondeu. */
static const wchar_t *viewer_relay_error_text(rd_err err)
{
    switch (err) {
    case RD_ERR_OFFLINE:
        return L"O computador com esse ID não está conectado ao servidor agora.\n\n"
               L"Confira o ID e se o RDesk está aberto lá, com o rodapé dizendo "
               L"\"Servidor: online\".";
    case RD_ERR_TIMEOUT:
        return L"O outro computador está online, mas não atendeu a tempo.\n\n"
               L"Ele pode estar ocupado com outra sessão. Tente de novo em instantes.";
    case RD_ERR_UNREACHABLE:
    case RD_ERR_NOT_FOUND:
        return L"Não foi possível falar com o SERVIDOR do RDesk.\n\n"
               L"Confira o endereço do servidor (botão de engrenagem no rodapé) e a "
               L"conexão com a internet.";
    case RD_ERR_BUSY:
        return L"O servidor está lotado no momento. Tente de novo em instantes.";
    case RD_ERR_UNTRUSTED:
        return L"O computador que respondeu NÃO tem o ID que você digitou.\n\n"
               L"A conexão foi cancelada por segurança (o servidor pode estar com "
               L"problema ou alguém tentou se passar pelo outro PC).";
    default:
        return NULL;   /* o resto tem o mesmo sentido da rede local */
    }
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
    const COLORREF backdrop = RGB(24, 24, 27);   /* cinza bem escuro: menos duro que preto puro */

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
        ui_fill(hdc, &cr, backdrop);     /* faixas ao redor da imagem */
    } else {
        ui_fill(hdc, &cr, backdrop);
        SetTextColor(hdc, RGB(228, 228, 231));
        SetBkMode(hdc, TRANSPARENT);
        SelectObject(hdc, g_app.fonts.title);
        static const wchar_t *const TEXT[] = {
            [PHASE_CONNECTING] = L"Conectando…",
            [PHASE_RELAY] = L"Conectando pela internet (via servidor)…\n\n"
                            L"Esperando o outro computador atender.",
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
            recent_record(vw->target, vw->peer_id);   /* entra (ou sobe) na lista de acesso rápido */
            wchar_t title[200];
            swprintf(title, sizeof title / sizeof title[0], L"RDesk — controlando %ls%ls", vw->target,
                     vw->via_relay ? L"  ·  via servidor" : L"");
            SetWindowTextW(hwnd, title);
        } else if (ev == RD_VIEWER_RESIZED || ev == RD_VIEWER_FRAME) {
            if (ev == RD_VIEWER_FRAME && !vw->codec_shown && vw->v != NULL) {
                /* Mostra o codec negociado no título (útil para diagnosticar). */
                vw->codec_shown = true;
                wchar_t title[220];
                swprintf(title, sizeof title / sizeof title[0], L"RDesk — controlando %ls  ·  %ls%ls",
                         vw->target, rd_viewer_is_h264(vw->v) ? L"H.264" : L"tiles",
                         vw->via_relay ? L"  ·  via servidor" : L"");
                SetWindowTextW(hwnd, title);
            }
            InvalidateRect(hwnd, NULL, FALSE);
        } else if (ev == RD_VIEWER_CLOSED) {
            if (err != RD_OK) {
                const wchar_t *relay_text = vw->via_relay ? viewer_relay_error_text(err) : NULL;
                MessageBoxW(hwnd, relay_text ? relay_text : viewer_error_text(err), L"RDesk",
                            MB_OK | MB_ICONINFORMATION);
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

/*
 * target: um ID ("93PB-6EYG-5DVC-MXZR", do jeito que for digitado) conecta
 * pela internet via servidor; qualquer outra coisa (IP, nome do PC) é rede
 * local, como antes. password: senha do acesso não supervisionado ("" = pedir aceite).
 */
static void viewer_open(const wchar_t *target, const wchar_t *password)
{
    char host8[256];
    if (WideCharToMultiByte(CP_UTF8, 0, target, -1, host8, sizeof host8, NULL, NULL) == 0) {
        MessageBoxW(g_app.main, L"Endereço inválido.", L"RDesk", MB_OK | MB_ICONWARNING);
        return;
    }
    char canon[RD_ID_STR_SIZE];
    const bool via_relay = rd_id_normalize(host8, canon);
    if (via_relay && strcmp(canon, g_app.my_id) == 0) {
        MessageBoxW(g_app.main, L"Esse é o ID deste computador. Digite o ID do OUTRO computador.",
                    L"RDesk", MB_OK | MB_ICONINFORMATION);
        return;
    }
    if (via_relay && g_app.relay_host[0] == '\0') {
        MessageBoxW(g_app.main,
                    L"Para conectar pelo ID é preciso um servidor do RDesk.\n\n"
                    L"Configure o endereço do servidor no botão de engrenagem, no rodapé "
                    L"da coluna \"Seu ID\". Na mesma rede, você também pode digitar o IP.",
                    L"RDesk", MB_OK | MB_ICONINFORMATION);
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
    if (via_relay) {
        utf8_to_wide(canon, vw->target, (int)(sizeof vw->target / sizeof vw->target[0]));
        /* Via servidor o verify não roda (o ID é conferido na sessão): o ID
         * para a lista de recentes já é o digitado. */
        memcpy(vw->peer_id, canon, sizeof vw->peer_id);
    } else {
        wcsncpy(vw->target, target, sizeof vw->target / sizeof vw->target[0] - 1);
    }
    vw->via_relay = via_relay;
    vw->phase = via_relay ? PHASE_RELAY : PHASE_CONNECTING;
    atomic_init(&vw->closing, false);

    wchar_t title[200];
    swprintf(title, sizeof title / sizeof title[0], L"RDesk — conectando a %ls…", vw->target);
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
    rd_err err = via_relay
        ? rd_viewer_start_relay(g_app.relay_host, g_app.relay_port, canon, g_app.identity, pw8, &cb, &vw->v)
        : rd_viewer_start(host8, RD_DEFAULT_PORT, g_app.identity, pw8, &cb, &vw->v);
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

/* --- Layout -------------------------------------------------------------------
 * Coordenadas pensadas em 96 DPI (escala 100%) e convertidas por R(): com
 * 150% de escala tudo fica 1,5x maior, sem texto cortado nem borrado. */

enum { MAIN_W = 840, MAIN_H = 584 };   /* área interna da janela, em 96 DPI */

static int S(int v)
{
    return scale_px(g_app.main, v);
}

/* Converte x,y,w,h em 96 DPI para RECT em pixels. Escalar as BORDAS (x e x+w)
 * em vez de x e w evita que arredondamentos abram frestas de 1 px. */
static RECT R(int x, int y, int w, int h)
{
    return (RECT){ S(x), S(y), S(x + w), S(y + h) };
}

static void move_to(HWND h, RECT r)
{
    SetWindowPos(h, NULL, r.left, r.top, r.right - r.left, r.bottom - r.top,
                 SWP_NOZORDER | SWP_NOACTIVATE);
}

/* A caixa de texto real fica sem borda, centralizada dentro da moldura
 * arredondada que nós pintamos (o EDIT nativo não tem cantos arredondados). */
static void place_edit(HWND edit, RECT frame)
{
    int eh = S(22), pad = S(12);
    int top = frame.top + ((frame.bottom - frame.top) - eh) / 2;
    move_to(edit, (RECT){ frame.left + pad, top, frame.right - pad, top + eh });
}

/* A caixa de status cresce durante a sessão (ganha o botão "Encerrar"); por
 * isso o layout é recalculado quando a sessão começa/termina. */
static void main_layout(void)
{
    main_layout_rects *L = &g_app.lay;
    const bool s = g_app.session_active;
    const int box_y = 146, box_h = s ? 134 : 92;
    const int d1 = box_y + box_h + 20, d2 = d1 + 138;

    /* Coluna da esquerda: "Este computador". */
    L->card_me = R(20, 20, 330, 544);
    L->id_text = R(44, 62, 244, 34);
    L->ips_text = R(44, 100, 282, 40);
    L->status_box = R(44, box_y, 282, box_h);
    L->status_title = R(74, box_y + 13, 238, 22);
    L->status_detail = R(58, box_y + 40, 254, s ? 44 : 40);
    L->div1_y = S(d1);
    L->div2_y = S(d2);
    L->ua_title = R(44, d1 + 18, 220, 22);
    L->ua_text = R(44, d1 + 44, 282, 36);
    L->auto_title = R(44, d2 + 18, 220, 22);
    L->auto_text = R(44, d2 + 44, 282, 36);
    L->footer = R(44, 524, 244, 32);   /* situação do servidor + engrenagem à direita */

    /* Coluna da direita: conectar + recentes. */
    L->card_conn = R(370, 20, 450, 186);
    L->conn_title = R(394, 40, 402, 24);
    L->conn_sub = R(394, 66, 402, 20);
    L->frame_ip = R(394, 100, 282, 40);
    L->frame_pw = R(394, 148, 282, 40);
    L->card_recent = R(370, 222, 450, 342);
    L->recent_title = R(394, 242, 250, 24);
    L->recent_hint = R(560, 245, 236, 20);
    L->list = R(382, 278, 426, 274);

    move_to(g_app.btn_copy, R(290, 63, 36, 32));
    move_to(g_app.btn_server, R(290, 524, 36, 32));
    move_to(g_app.btn_end, R(58, box_y + box_h - 14 - 34, 254, 34));
    ShowWindow(g_app.btn_end, s ? SW_SHOWNA : SW_HIDE);
    move_to(g_app.tog_ua, R(282, d1 + 16, 44, 26));
    move_to(g_app.btn_setpw, R(44, d1 + 86, 150, 34));
    move_to(g_app.tog_autostart, R(282, d2 + 16, 44, 26));
    move_to(g_app.btn_connect, R(688, 100, 108, 40));
    place_edit(g_app.edit_ip, L->frame_ip);
    place_edit(g_app.edit_pw, L->frame_pw);
    move_to(g_app.list_recent, L->list);
    InvalidateRect(g_app.main, NULL, FALSE);
}

/* --- Pintura da janela principal ------------------------------------------- */

static void paint_status(HDC dc)
{
    const main_layout_rects *L = &g_app.lay;
    COLORREF bg, border, dot, title_c, detail_c;
    switch (g_app.st_kind) {
    case ST_SESSION:   /* indicador visível de sessão (regra do projeto) */
        bg = RGB(254, 242, 242); border = RGB(254, 202, 202); dot = UI_DANGER;
        title_c = UI_DANGER_DARK; detail_c = UI_DANGER_DARK;
        break;
    case ST_WARN:
        bg = RGB(255, 251, 235); border = RGB(253, 230, 138); dot = UI_WARN;
        title_c = UI_TEXT; detail_c = UI_MUTED;
        break;
    case ST_OFF:
        bg = RGB(249, 250, 251); border = UI_BORDER; dot = UI_MUTED;
        title_c = UI_TEXT; detail_c = UI_MUTED;
        break;
    case ST_READY:
    default:
        bg = RGB(240, 253, 244); border = RGB(187, 247, 208); dot = UI_SUCCESS;
        title_c = UI_TEXT; detail_c = UI_MUTED;
        break;
    }
    ui_round_rect(dc, &L->status_box, S(10), bg, border, 1);
    ui_circle(dc, L->status_box.left + S(18), (L->status_title.top + L->status_title.bottom) / 2, S(5), dot);
    ui_text(dc, g_app.fonts.body_bold, title_c, &L->status_title, g_app.st_title,
            DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS);
    ui_text(dc, g_app.fonts.small, detail_c, &L->status_detail, g_app.st_detail, DT_WORDBREAK);
}

static void paint_divider(HDC dc, int y)
{
    RECT d = { S(44), y, S(326), y + 1 };   /* 1 px em qualquer escala: linha fina */
    ui_fill(dc, &d, UI_BORDER);
}

static void paint_frame(HDC dc, const RECT *frame, HWND edit)
{
    bool focused = GetFocus() == edit;
    /* Com foco: borda azul mais grossa, o jeito moderno de mostrar onde se digita. */
    ui_round_rect(dc, frame, S(8), UI_CARD, focused ? UI_ACCENT : UI_INPUT_BORDER, focused ? S(2) : 1);
}

/* Rodapé: bolinha + situação do servidor (o que diz se o PC está alcançável
 * pelo ID). A engrenagem ao lado abre a configuração. */
static void paint_relay_footer(HDC dc)
{
    const main_layout_rects *L = &g_app.lay;
    wchar_t text[300], host[256];
    utf8_to_wide(g_app.relay_host, host, 256);
    COLORREF dot = UI_MUTED;
    switch (g_app.relay) {
    case RELAY_ONLINE:
        dot = UI_SUCCESS;
        swprintf(text, sizeof text / sizeof text[0], L"Servidor: online (%ls)", host);
        break;
    case RELAY_CONNECTING:
        dot = UI_WARN;
        swprintf(text, sizeof text / sizeof text[0], L"Servidor: conectando a %ls…", host);
        break;
    case RELAY_OFFLINE: {
        dot = UI_DANGER;
        wchar_t why[64];
        utf8_to_wide(rd_err_str(g_app.relay_err), why, 64);
        swprintf(text, sizeof text / sizeof text[0], L"Servidor: sem conexão (%ls)", why);
        break;
    }
    case RELAY_UNSET:
    default:
        swprintf(text, sizeof text / sizeof text[0], L"Servidor não configurado: só rede local");
        break;
    }
    int cy = (L->footer.top + L->footer.bottom) / 2;
    ui_circle(dc, L->footer.left + S(5), cy, S(4), dot);
    RECT ft = L->footer;
    ft.left += S(16);
    ui_text(dc, g_app.fonts.small, UI_MUTED, &ft, text, DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS);
}

static void main_paint(HWND hwnd)
{
    PAINTSTRUCT ps;
    HDC hdc = BeginPaint(hwnd, &ps);
    RECT cr;
    GetClientRect(hwnd, &cr);
    ui_buffer buf;
    ui_buffer_begin(&buf, hdc, &cr);
    HDC dc = buf.dc;
    const main_layout_rects *L = &g_app.lay;
    const ui_fonts *F = &g_app.fonts;

    ui_fill(dc, &cr, UI_BG);
    ui_round_rect(dc, &L->card_me, S(12), UI_CARD, UI_BORDER, 1);
    ui_round_rect(dc, &L->card_conn, S(12), UI_CARD, UI_BORDER, 1);
    ui_round_rect(dc, &L->card_recent, S(12), UI_CARD, UI_BORDER, 1);

    /* --- Este computador --- */
    RECT r = R(44, 40, 240, 18);
    ui_text(dc, F->small_bold, UI_MUTED, &r, L"SEU ID", DT_SINGLELINE | DT_VCENTER);
    wchar_t wid[RD_ID_STR_SIZE];
    utf8_to_wide(g_app.my_id, wid, RD_ID_STR_SIZE);
    /* O ID precisa aparecer INTEIRO (a pessoa vai ditá-lo). Letras largas como
     * M e W mudam a largura: se não couber na fonte grande, usa a menor. */
    HFONT idf = F->id;
    SIZE ext = { 0 };
    HGDIOBJ prev = SelectObject(dc, idf);
    GetTextExtentPoint32W(dc, wid, (int)wcslen(wid), &ext);
    SelectObject(dc, prev);
    if (ext.cx > L->id_text.right - L->id_text.left) {
        idf = F->title;
    }
    ui_text(dc, idf, UI_TEXT, &L->id_text, wid, DT_SINGLELINE | DT_VCENTER);
    if (g_app.id_copied) {
        ui_text(dc, F->small, UI_SUCCESS, &L->ips_text, L"ID copiado para a área de transferência.",
                DT_WORDBREAK);
    } else {
        ui_text(dc, F->small, UI_MUTED, &L->ips_text, g_app.ips, DT_WORDBREAK);
    }
    paint_status(dc);

    paint_divider(dc, L->div1_y);
    ui_text(dc, F->body_bold, UI_TEXT, &L->ua_title, L"Acesso não supervisionado",
            DT_SINGLELINE | DT_VCENTER);
    AcquireSRWLockShared(&g_ua_lock);
    bool ua_on = g_ua.enabled;
    ReleaseSRWLockShared(&g_ua_lock);
    ui_text(dc, F->small, ua_on ? UI_WARN : UI_MUTED, &L->ua_text, g_app.ua_text, DT_WORDBREAK);

    paint_divider(dc, L->div2_y);
    ui_text(dc, F->body_bold, UI_TEXT, &L->auto_title, L"Iniciar com o Windows",
            DT_SINGLELINE | DT_VCENTER);
    ui_text(dc, F->small, UI_MUTED, &L->auto_text,
            L"Abre escondido na bandeja (perto do relógio) quando você entra no Windows.",
            DT_WORDBREAK);

    paint_relay_footer(dc);

    /* --- Conectar --- */
    ui_text(dc, F->title, UI_TEXT, &L->conn_title, L"Controlar outro computador",
            DT_SINGLELINE | DT_VCENTER);
    ui_text(dc, F->small, UI_MUTED, &L->conn_sub,
            L"Digite o ID (pela internet) ou o IP (mesma rede) do outro computador.",
            DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS);
    paint_frame(dc, &L->frame_ip, g_app.edit_ip);
    paint_frame(dc, &L->frame_pw, g_app.edit_pw);

    /* --- Recentes --- */
    ui_text(dc, F->title, UI_TEXT, &L->recent_title, L"Conexões recentes", DT_SINGLELINE | DT_VCENTER);
    if (g_app.recent.count > 0) {
        ui_text(dc, F->small, UI_MUTED, &L->recent_hint, L"Duplo clique para conectar",
                DT_SINGLELINE | DT_VCENTER | DT_RIGHT);
    } else {
        /* Estado vazio: explica o que vai aparecer ali, em vez de um branco mudo. */
        int cx = (L->list.left + L->list.right) / 2, cy = L->list.top + S(64);
        ui_circle(dc, cx, cy, S(28), UI_ACCENT_LIGHT);
        RECT ic = { cx - S(28), cy - S(28), cx + S(28), cy + S(28) };
        ui_text(dc, F->icon_big, UI_ACCENT, &ic, L"\xE7F4", DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        RECT t1 = { L->list.left, cy + S(40), L->list.right, cy + S(62) };
        ui_text(dc, F->body_bold, UI_TEXT, &t1, L"Nenhuma conexão ainda", DT_CENTER | DT_SINGLELINE | DT_VCENTER);
        RECT t2 = { L->list.left + S(40), cy + S(66), L->list.right - S(40), cy + S(106) };
        ui_text(dc, F->small, UI_MUTED, &t2,
                L"Os computadores que você acessar aparecem aqui para conectar de novo sem digitar o IP.",
                DT_CENTER | DT_WORDBREAK);
    }

    ui_buffer_end(&buf);
    EndPaint(hwnd, &ps);
}

/* --- Conexões recentes ------------------------------------------------------- */

/* "há 5 min", "ontem", "12/03/2026": mais fácil de ler que data e hora cruas. */
static void format_ago(int64_t when, wchar_t *out, size_t cap)
{
    int64_t d = (int64_t)time(NULL) - when;
    if (d < 60) {
        swprintf(out, cap, L"agora");
    } else if (d < 3600) {
        swprintf(out, cap, L"há %lld min", (long long)(d / 60));
    } else if (d < 86400) {
        swprintf(out, cap, L"há %lld h", (long long)(d / 3600));
    } else if (d < 2 * 86400) {
        swprintf(out, cap, L"ontem");
    } else if (d < 7 * 86400) {
        swprintf(out, cap, L"há %lld dias", (long long)(d / 86400));
    } else {
        /* Segundos Unix -> FILETIME (intervalos de 100 ns desde 1601) -> data local. */
        ULONGLONG ft = ((ULONGLONG)when + 11644473600ULL) * 10000000ULL;
        FILETIME f = { (DWORD)ft, (DWORD)(ft >> 32) };
        SYSTEMTIME utc, loc;
        if (FileTimeToSystemTime(&f, &utc) && SystemTimeToTzSpecificLocalTime(NULL, &utc, &loc)) {
            swprintf(out, cap, L"%02u/%02u/%04u", loc.wDay, loc.wMonth, loc.wYear);
        } else {
            out[0] = L'\0';
        }
    }
}

static void draw_recent_item(const DRAWITEMSTRUCT *dis)
{
    ui_buffer buf;
    ui_buffer_begin(&buf, dis->hDC, &dis->rcItem);
    HDC dc = buf.dc;
    int w = dis->rcItem.right - dis->rcItem.left, h = dis->rcItem.bottom - dis->rcItem.top;
    RECT r = { 0, 0, w, h };
    ui_fill(dc, &r, UI_CARD);
    if (dis->itemID == (UINT)-1 || dis->itemID >= g_app.recent.count) {
        ui_buffer_end(&buf);   /* lista vazia com foco: só o fundo */
        return;
    }
    const rd_recent_entry *e = &g_app.recent.e[dis->itemID];
    const ui_fonts *F = &g_app.fonts;
    bool sel = (dis->itemState & ODS_SELECTED) != 0;
    bool focus = (dis->itemState & ODS_FOCUS) && !(dis->itemState & ODS_NOFOCUSRECT);

    RECT pill = { S(4), S(2), w - S(4), h - S(2) };
    if (sel) {
        ui_round_rect(dc, &pill, S(8), UI_ACCENT_LIGHT, RGB(191, 219, 254), 1);
    }
    /* Avatar: círculo com o ícone de monitor. */
    int cy = h / 2, ar = S(18), ax = S(16) + ar;
    ui_circle(dc, ax, cy, ar, sel ? RGB(219, 234, 254) : RGB(243, 244, 246));
    RECT ic = { ax - ar, cy - ar, ax + ar, cy + ar };
    ui_text(dc, F->icon, sel ? UI_ACCENT : UI_MUTED, &ic, L"\xE7F4", DT_CENTER | DT_VCENTER | DT_SINGLELINE);

    wchar_t host[RD_RECENT_HOST_MAX], label[RD_RECENT_LABEL_MAX], id[RD_ID_STR_SIZE];
    wchar_t sub[256], when[32];
    utf8_to_wide(e->host, host, RD_RECENT_HOST_MAX);
    utf8_to_wide(e->label, label, RD_RECENT_LABEL_MAX);
    utf8_to_wide(e->id, id, RD_ID_STR_SIZE);
    /* Com apelido: o apelido é o título e o IP desce para a 2ª linha. */
    const size_t cap = sizeof sub / sizeof sub[0];
    const bool by_id = strcmp(e->host, e->id) == 0;   /* conectado pelo ID (via servidor) */
    if (by_id && label[0] != L'\0') {
        swprintf(sub, cap, L"%ls  ·  pela internet", host);
    } else if (by_id) {
        swprintf(sub, cap, L"Pela internet (via servidor)");
    } else if (label[0] != L'\0' && id[0] != L'\0') {
        swprintf(sub, cap, L"%ls  ·  ID %ls", host, id);
    } else if (label[0] != L'\0') {
        swprintf(sub, cap, L"%ls", host);
    } else if (id[0] != L'\0') {
        swprintf(sub, cap, L"ID %ls", id);
    } else {
        swprintf(sub, cap, L"ID ainda não confirmado");
    }
    format_ago(e->last_used, when, sizeof when / sizeof when[0]);

    int tx = ax + ar + S(12), right = w - S(104);
    RECT tr = { tx, cy - S(20), right, cy };
    ui_text(dc, F->body_bold, UI_TEXT, &tr, label[0] ? label : host,
            DT_SINGLELINE | DT_BOTTOM | DT_END_ELLIPSIS);
    RECT sr = { tx, cy + S(1), right, cy + S(20) };
    ui_text(dc, F->small, UI_MUTED, &sr, sub, DT_SINGLELINE | DT_TOP | DT_END_ELLIPSIS);
    RECT wr = { w - S(100), 0, w - S(16), h };
    ui_text(dc, F->small, UI_MUTED, &wr, when, DT_SINGLELINE | DT_VCENTER | DT_RIGHT);
    if (focus) {
        ui_round_rect(dc, &pill, S(8), UI_NONE, UI_ACCENT, S(2));
    }
    ui_buffer_end(&buf);
}

static void recent_save(void)
{
    /* static: 64 KB fora da pilha. Só a thread da UI chama (sem concorrência). */
    static char text[RD_RECENT_MAX_FILE];
    size_t len = 0;
    if (rd_recent_serialize(&g_app.recent, text, sizeof text, &len) == RD_OK) {
        rd_fs_write_file(g_app.recent_path, text, len);   /* falha: a lista só não sobrevive ao reinício */
    }
}

static void main_refresh_recent(void)
{
    HWND lb = g_app.list_recent;
    SendMessageW(lb, WM_SETREDRAW, FALSE, 0);   /* sem piscar enquanto refaz a lista */
    SendMessageW(lb, LB_RESETCONTENT, 0, 0);
    for (size_t i = 0; i < g_app.recent.count; i++) {
        /* Lista owner-draw sem LBS_HASSTRINGS: o "texto" é só um número; o
         * desenho lê a entrada g_app.recent.e[i] diretamente. */
        SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)i);
    }
    SendMessageW(lb, WM_SETREDRAW, TRUE, 0);
    ShowWindow(lb, g_app.recent.count > 0 ? SW_SHOWNA : SW_HIDE);
    InvalidateRect(lb, NULL, TRUE);
    InvalidateRect(g_app.main, &g_app.lay.card_recent, FALSE);
}

/* Conexão concluída: entra no topo da lista (ou sobe para lá). */
static void recent_record(const wchar_t *host, const char *id)
{
    char host8[RD_RECENT_HOST_MAX];
    if (WideCharToMultiByte(CP_UTF8, 0, host, -1, host8, sizeof host8, NULL, NULL) == 0) {
        return;
    }
    if (rd_recent_touch(&g_app.recent, host8, id, (int64_t)time(NULL)) == RD_OK) {
        recent_save();
        main_refresh_recent();
    }
}

static int recent_selected(void)
{
    LRESULT i = SendMessageW(g_app.list_recent, LB_GETCURSEL, 0, 0);
    return (i == LB_ERR || (size_t)i >= g_app.recent.count) ? -1 : (int)i;
}

/* Copia o endereço da entrada para o campo de IP (a senha não é guardada). */
static void recent_fill_ip(int index)
{
    wchar_t host[RD_RECENT_HOST_MAX];
    utf8_to_wide(g_app.recent.e[index].host, host, RD_RECENT_HOST_MAX);
    SetWindowTextW(g_app.edit_ip, host);
}

static void recent_remove(int index)
{
    if (rd_recent_remove(&g_app.recent, (size_t)index) == RD_OK) {
        recent_save();
        main_refresh_recent();
    }
}

static INT_PTR CALLBACK rename_dialog_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_INITDIALOG) {
        int index = (int)lp;
        SetWindowLongPtrW(dlg, DWLP_USER, (LONG_PTR)index);
        wchar_t text[RD_RECENT_HOST_MAX + 32], label[RD_RECENT_LABEL_MAX], host[RD_RECENT_HOST_MAX];
        utf8_to_wide(g_app.recent.e[index].host, host, RD_RECENT_HOST_MAX);
        utf8_to_wide(g_app.recent.e[index].label, label, RD_RECENT_LABEL_MAX);
        swprintf(text, sizeof text / sizeof text[0], L"Apelido para %ls (vazio = mostrar o IP):", host);
        SetDlgItemTextW(dlg, IDC_RENAME_HINT, text);
        SetDlgItemTextW(dlg, IDC_RENAME_EDIT, label);
        SendDlgItemMessageW(dlg, IDC_RENAME_EDIT, EM_LIMITTEXT, 40, 0);
        SendDlgItemMessageW(dlg, IDC_RENAME_EDIT, EM_SETSEL, 0, -1);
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
    int index = (int)GetWindowLongPtrW(dlg, DWLP_USER);
    wchar_t label[48];
    char label8[RD_RECENT_LABEL_MAX];
    GetDlgItemTextW(dlg, IDC_RENAME_EDIT, label, 48);
    if (WideCharToMultiByte(CP_UTF8, 0, label, -1, label8, sizeof label8, NULL, NULL) == 0 ||
        rd_recent_set_label(&g_app.recent, (size_t)index, label8) != RD_OK) {
        MessageBoxW(dlg, L"Apelido inválido ou longo demais.", L"RDesk", MB_OK | MB_ICONWARNING);
        return TRUE;
    }
    EndDialog(dlg, IDOK);
    return TRUE;
}

static void main_connect(void);

/* Menu do botão direito na lista (ou tecla de menu / Shift+F10). */
static void main_recent_menu(LPARAM lp)
{
    HWND lb = g_app.list_recent;
    POINT pt = { GET_X_LPARAM(lp), GET_Y_LPARAM(lp) };
    int index;
    if (pt.x == -1 && pt.y == -1) {   /* veio do teclado: abre sobre o item selecionado */
        index = recent_selected();
        RECT ir;
        if (index < 0 || SendMessageW(lb, LB_GETITEMRECT, (WPARAM)index, (LPARAM)&ir) == LB_ERR) {
            return;
        }
        pt = (POINT){ ir.left + S(60), (ir.top + ir.bottom) / 2 };
        ClientToScreen(lb, &pt);
    } else {
        POINT c = pt;
        ScreenToClient(lb, &c);
        if (c.x < 0 || c.y < 0) {
            return;
        }
        LRESULT hit = SendMessageW(lb, LB_ITEMFROMPOINT, 0, MAKELPARAM(c.x, c.y));
        if (HIWORD(hit) != 0 || LOWORD(hit) >= g_app.recent.count) {
            return;   /* clicou no espaço vazio abaixo dos itens */
        }
        index = LOWORD(hit);
        SendMessageW(lb, LB_SETCURSEL, (WPARAM)index, 0);
        recent_fill_ip(index);
    }
    HMENU menu = CreatePopupMenu();
    AppendMenuW(menu, MF_STRING | MF_DEFAULT, ID_RECENT_CONNECT, L"Conectar");
    AppendMenuW(menu, MF_STRING, ID_RECENT_RENAME, L"Dar um apelido…");
    AppendMenuW(menu, MF_SEPARATOR, 0, NULL);
    AppendMenuW(menu, MF_STRING, ID_RECENT_REMOVE, L"Remover da lista");
    /* TPM_RETURNCMD: devolve a escolha aqui mesmo, sem passar por WM_COMMAND,
     * então sabemos com certeza a qual item ela se refere. */
    int cmd = (int)TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON, pt.x, pt.y, 0, g_app.main, NULL);
    DestroyMenu(menu);
    if (cmd == ID_RECENT_CONNECT) {
        recent_fill_ip(index);
        main_connect();
    } else if (cmd == ID_RECENT_RENAME) {
        if (DialogBoxParamW(g_app.inst, MAKEINTRESOURCEW(IDD_RENAME), g_app.main, rename_dialog_proc,
                            (LPARAM)index) == IDOK) {
            recent_save();
            InvalidateRect(lb, NULL, FALSE);
        }
    } else if (cmd == ID_RECENT_REMOVE) {
        recent_remove(index);
    }
}

/* --- Controles da janela principal ------------------------------------------ */

static HWND make_edit(HWND parent, int id, DWORD extra, const wchar_t *cue)
{
    HWND e = CreateWindowExW(0, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL | extra,
                             0, 0, 10, 10, parent, (HMENU)(INT_PTR)id, g_app.inst, NULL);
    SendMessageW(e, WM_SETFONT, (WPARAM)g_app.fonts.body, FALSE);
    SendMessageW(e, EM_SETCUEBANNER, TRUE, (LPARAM)cue);   /* texto cinza de exemplo */
    return e;
}

static void main_create_controls(HWND hwnd)
{
    ui_fonts_create(&g_app.fonts, GetDpiForWindow(hwnd));
    g_app.br_card = CreateSolidBrush(UI_CARD);

    char ips8[256] = "";
    rd_net_local_addresses(ips8, sizeof ips8);
    wchar_t ips[200];
    utf8_to_wide(ips8[0] ? ips8 : "(sem rede)", ips, 200);
    swprintf(g_app.ips, sizeof g_app.ips / sizeof g_app.ips[0], L"Endereço deste PC:  %ls", ips);

    /* A ordem de criação é a ordem do Tab: primeiro o que mais se usa. */
    g_app.edit_ip = make_edit(hwnd, ID_EDIT_IP, 0, L"ID ou IP do outro PC");
    g_app.edit_pw = make_edit(hwnd, ID_EDIT_CONN_PW, ES_PASSWORD,
                              L"Senha de acesso (opcional)");
    SendMessageW(g_app.edit_pw, EM_LIMITTEXT, RD_MAX_PASSWORD / 4, 0);
    g_app.btn_connect = ui_button_create(hwnd, g_app.inst, ID_BTN_CONNECT, UI_BTN_PRIMARY, L"Conectar",
                                         g_app.fonts.body_bold, UI_CARD);
    g_app.list_recent = CreateWindowExW(0, L"LISTBOX", L"Conexões recentes",
        WS_CHILD | WS_TABSTOP | WS_VSCROLL | LBS_OWNERDRAWFIXED | LBS_NOTIFY |
        LBS_NOINTEGRALHEIGHT | LBS_WANTKEYBOARDINPUT,
        0, 0, 10, 10, hwnd, (HMENU)(INT_PTR)ID_LIST_RECENT, g_app.inst, NULL);
    SetWindowTheme(g_app.list_recent, L"Explorer", NULL);   /* barra de rolagem no estilo atual */

    g_app.btn_copy = ui_button_create(hwnd, g_app.inst, ID_BTN_COPY, UI_BTN_ICON, L"Copiar ID",
                                      g_app.fonts.icon, UI_CARD);
    ui_button_set_glyph(g_app.btn_copy, 0xE8C8);
    g_app.btn_server = ui_button_create(hwnd, g_app.inst, ID_BTN_SERVER, UI_BTN_ICON,
                                        L"Configurar servidor", g_app.fonts.icon, UI_CARD);
    ui_button_set_glyph(g_app.btn_server, 0xE713);   /* engrenagem */
    g_app.btn_end = ui_button_create(hwnd, g_app.inst, ID_BTN_END, UI_BTN_DANGER, L"Encerrar sessão",
                                     g_app.fonts.body_bold, RGB(254, 242, 242));
    g_app.tog_ua = ui_button_create(hwnd, g_app.inst, ID_CHK_UNATTENDED, UI_BTN_TOGGLE,
                                    L"Acesso não supervisionado", g_app.fonts.body, UI_CARD);
    g_app.btn_setpw = ui_button_create(hwnd, g_app.inst, ID_BTN_SETPW, UI_BTN_SECONDARY, L"Definir senha…",
                                       g_app.fonts.body, UI_CARD);
    g_app.tog_autostart = ui_button_create(hwnd, g_app.inst, ID_CHK_AUTOSTART, UI_BTN_TOGGLE,
                                           L"Iniciar com o Windows", g_app.fonts.body, UI_CARD);
    main_layout();
    main_refresh_recent();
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
    ui_toggle_set(g_app.tog_ua, enabled);
    swprintf(g_app.ua_text, sizeof g_app.ua_text / sizeof g_app.ua_text[0], L"%ls",
        !has ? L"Entrar neste PC só com uma senha, sem alguém aceitar. Defina a senha para ligar."
             : enabled ? L"LIGADO: quem souber a senha entra sem você aceitar (o aviso de sessão aparece)."
                       : L"Desligado. A senha já está definida.");
    InvalidateRect(g_app.main, &g_app.lay.ua_text, FALSE);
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
    /* A chave é desenhada por nós: o clique não a muda sozinho. "Querer" é o
     * contrário do estado atual; o estado final vem de g_ua no fim. */
    bool want = !ui_toggle_get(g_app.tog_ua);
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

static void main_set_status(status_kind kind, const wchar_t *title, const wchar_t *detail)
{
    g_app.st_kind = kind;
    swprintf(g_app.st_title, sizeof g_app.st_title / sizeof g_app.st_title[0], L"%ls", title);
    swprintf(g_app.st_detail, sizeof g_app.st_detail / sizeof g_app.st_detail[0], L"%ls", detail);
    InvalidateRect(g_app.main, &g_app.lay.status_box, FALSE);
}

static const wchar_t READY_TITLE[] = L"Pronto para receber conexões";
static const wchar_t READY_DETAIL[] =
    L"Quem vai acessar digita o seu ID (pela internet) ou o endereço acima (mesma rede).";

static void main_set_session(bool active)
{
    g_app.session_active = active;
    main_layout();   /* a caixa de status muda de tamanho (botão "Encerrar sessão") */
}

/* --- Servidor de encontro (M4) ------------------------------------------------
 * Configuração em %LOCALAPPDATA%\RDesk\server.txt: uma linha "host" ou
 * "host:porta". Sem arquivo (padrão) = só rede local: o RDesk não conversa
 * com nenhum servidor sem a pessoa configurar. */

/* "relay.exemplo.com:47080" -> host + porta (porta padrão se omitida).
 * Texto vazio é válido (= desligado). */
static bool parse_server(const char *in, char host[256], uint16_t *port)
{
    while (*in == ' ' || *in == '\t') {
        in++;
    }
    size_t n = strlen(in);
    while (n > 0 && (in[n - 1] == ' ' || in[n - 1] == '\t' || in[n - 1] == '\r' || in[n - 1] == '\n')) {
        n--;
    }
    if (n >= 256) {
        return false;
    }
    *port = RD_RELAY_PORT;
    const char *colon = memchr(in, ':', n);
    size_t host_len = n;
    if (colon != NULL) {
        host_len = (size_t)(colon - in);
        unsigned long p = 0;
        size_t digits = 0;
        for (const char *c = colon + 1; c < in + n; c++, digits++) {
            if (*c < '0' || *c > '9' || digits >= 5) {
                return false;   /* outro ':' (IPv6, ainda não suportado aqui) ou lixo */
            }
            p = p * 10 + (unsigned long)(*c - '0');
        }
        if (digits == 0 || p == 0 || p > 65535) {
            return false;
        }
        *port = (uint16_t)p;
    }
    for (size_t i = 0; i < host_len; i++) {
        if ((unsigned char)in[i] <= ' ' || (unsigned char)in[i] > '~') {
            return false;   /* nome de servidor: ASCII sem espaços */
        }
    }
    memcpy(host, in, host_len);
    host[host_len] = '\0';
    return colon == NULL || host_len > 0;
}

/* Liga/desliga o plantão conforme a configuração atual. Pode demorar até
 * ~5 s ao trocar de servidor (espera o agente antigo terminar). */
static void relay_apply(void)
{
    g_app.relay = g_app.relay_host[0] != '\0' ? RELAY_CONNECTING : RELAY_UNSET;
    InvalidateRect(g_app.main, &g_app.lay.footer, FALSE);
    if (g_app.host == NULL) {
        return;
    }
    HCURSOR old = SetCursor(LoadCursorW(NULL, IDC_WAIT));
    rd_err err = rd_host_set_relay(g_app.host, g_app.relay_host, g_app.relay_port);
    SetCursor(old);
    if (err != RD_OK) {
        g_app.relay = RELAY_OFFLINE;
        g_app.relay_err = err;
    }
}

static void relay_load(void)
{
    uint8_t *text = NULL;
    size_t len = 0;
    char line[300] = "";
    if (rd_fs_read_file(g_app.server_path, sizeof line - 1, &text, &len) == RD_OK) {
        memcpy(line, text, len);
        line[len] = '\0';
        char *nl = strchr(line, '\n');
        if (nl != NULL) {
            *nl = '\0';
        }
    }
    free(text);
    if (!parse_server(line, g_app.relay_host, &g_app.relay_port)) {
        g_app.relay_host[0] = '\0';   /* arquivo estragado: fica só na rede local */
    }
}

static INT_PTR CALLBACK server_dialog_proc(HWND dlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)lp;
    if (msg == WM_INITDIALOG) {
        wchar_t cur[300] = L"";
        if (g_app.relay_host[0] != '\0') {
            wchar_t host[256];
            utf8_to_wide(g_app.relay_host, host, 256);
            if (g_app.relay_port == RD_RELAY_PORT) {
                swprintf(cur, sizeof cur / sizeof cur[0], L"%ls", host);
            } else {
                swprintf(cur, sizeof cur / sizeof cur[0], L"%ls:%u", host, (unsigned)g_app.relay_port);
            }
        }
        SetDlgItemTextW(dlg, IDC_SERVER_EDIT, cur);
        SendDlgItemMessageW(dlg, IDC_SERVER_EDIT, EM_LIMITTEXT, 255, 0);
        SendDlgItemMessageW(dlg, IDC_SERVER_EDIT, EM_SETSEL, 0, -1);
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
    wchar_t w[300];
    char text[300], host[256];
    uint16_t port = 0;
    GetDlgItemTextW(dlg, IDC_SERVER_EDIT, w, 300);
    if (WideCharToMultiByte(CP_UTF8, 0, w, -1, text, sizeof text, NULL, NULL) == 0 ||
        !parse_server(text, host, &port)) {
        MessageBoxW(dlg, L"Endereço inválido. Use algo como 192.168.1.10, relay.exemplo.com ou "
                    L"relay.exemplo.com:47080.", L"RDesk", MB_OK | MB_ICONWARNING);
        return TRUE;
    }
    char line[300];
    int len = host[0] == '\0' ? 0
            : port == RD_RELAY_PORT ? snprintf(line, sizeof line, "%s\n", host)
                                    : snprintf(line, sizeof line, "%s:%u\n", host, (unsigned)port);
    rd_err err = len > 0 ? rd_fs_write_file(g_app.server_path, line, (size_t)len)
                         : rd_fs_remove(g_app.server_path);
    if (err != RD_OK) {
        MessageBoxW(dlg, L"Não foi possível salvar a configuração.", L"RDesk", MB_OK | MB_ICONERROR);
        return TRUE;
    }
    memcpy(g_app.relay_host, host, sizeof g_app.relay_host);
    g_app.relay_port = port;
    EndDialog(dlg, IDOK);
    return TRUE;
}

static void main_configure_server(void)
{
    if (DialogBoxParamW(g_app.inst, MAKEINTRESOURCEW(IDD_SERVER), g_app.main, server_dialog_proc, 0) == IDOK) {
        relay_apply();
    }
}

static void main_on_host_event(host_note *n)
{
    wchar_t text[300];
    switch (n->ev) {
    case RD_HOST_SESSION_STARTED:
    case RD_HOST_SESSION_STARTED_UNATTENDED: {
        bool with_pw = n->ev == RD_HOST_SESSION_STARTED_UNATTENDED;
        swprintf(text, sizeof text / sizeof text[0], L"Por %ls  ·  ID %ls%ls", n->peer, n->peer_id,
                 with_pw ? L"\nEntrou com a senha (sem precisar aceitar)." : L"");
        main_set_status(ST_SESSION, L"Este PC está sendo controlado", text);
        main_set_session(true);
        SetWindowTextW(g_app.main, L"RDesk — EM SESSÃO (sendo controlado)");
        /* Indicador visível (regra do projeto): mesmo escondido na bandeja, a
         * janela VOLTA a aparecer (sem roubar o foco de quem está digitando),
         * o ícone fica vermelho e o Windows mostra uma notificação. */
        main_show(false);
        FlashWindow(g_app.main, TRUE);
        tray_set_session(true, L"RDesk — ESTE PC ESTÁ SENDO CONTROLADO");
        wchar_t note[160];
        swprintf(note, sizeof note / sizeof note[0], L"%ls (ID %ls)%ls", n->peer, n->peer_id,
                 with_pw ? L" entrou com a senha." : L"");
        tray_notify(L"Este PC está sendo controlado", note, true);
        break;
    }
    case RD_HOST_SESSION_ENDED: {
        wchar_t why[64];
        utf8_to_wide(rd_err_str(n->err), why, 64);
        swprintf(text, sizeof text / sizeof text[0], L"A sessão com %ls terminou (%ls).", n->peer, why);
        main_set_status(ST_READY, READY_TITLE, text);
        main_set_session(false);
        SetWindowTextW(g_app.main, L"RDesk");
        tray_set_session(false, L"RDesk — aguardando conexões");
        tray_notify(L"Sessão encerrada", L"Ninguém está mais controlando este PC.", false);
        break;
    }
    case RD_HOST_REJECTED:
        swprintf(text, sizeof text / sizeof text[0], L"O pedido de %ls foi recusado.", n->peer);
        main_set_status(ST_READY, READY_TITLE, text);
        break;
    case RD_HOST_AUTH_FAILED: {
        /* Transparência: o dono do PC vê que alguém tentou a senha. */
        bool locked = n->err == RD_ERR_LOCKED;
        swprintf(text, sizeof text / sizeof text[0],
                 locked ? L"%ls errou a senha muitas vezes. O acesso por senha está bloqueado por alguns minutos."
                        : L"%ls tentou entrar com a senha errada. Continua aguardando conexões.",
                 n->peer);
        main_set_status(ST_WARN, locked ? L"Acesso por senha bloqueado" : L"Senha errada recebida", text);
        FlashWindow(g_app.main, TRUE);
        tray_notify(L"Tentativa de acesso com senha errada", text, true);
        break;
    }
    case RD_HOST_RELAY_STATUS:
        if (g_app.relay_host[0] != '\0') {   /* aviso atrasado de um servidor já desligado: ignora */
            g_app.relay = n->err == RD_OK ? RELAY_ONLINE : RELAY_OFFLINE;
            g_app.relay_err = n->err;
            InvalidateRect(g_app.main, &g_app.lay.footer, FALSE);
        }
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

/* Conectar ao IP digitado (com a senha opcional). */
static void main_connect(void)
{
    wchar_t ip[128], pw[64];
    GetWindowTextW(g_app.edit_ip, ip, 128);
    GetWindowTextW(g_app.edit_pw, pw, 64);
    /* Espaços nas pontas (comum ao colar um IP) viram parte do endereço e a
     * conexão falharia: recorta antes. */
    wchar_t *start = ip;
    while (*start == L' ' || *start == L'\t') {
        start++;
    }
    size_t n = wcslen(start);
    while (n > 0 && (start[n - 1] == L' ' || start[n - 1] == L'\t')) {
        start[--n] = L'\0';
    }
    if (start[0] == L'\0') {
        MessageBoxW(g_app.main, L"Digite o IP do outro computador (ou escolha uma conexão recente).",
                    L"RDesk", MB_OK | MB_ICONINFORMATION);
        SetFocus(g_app.edit_ip);
    } else {
        viewer_open(start, pw);
    }
    SecureZeroMemory(pw, sizeof pw);
}

static void main_copy_id(void)
{
    wchar_t wid[RD_ID_STR_SIZE];
    utf8_to_wide(g_app.my_id, wid, RD_ID_STR_SIZE);
    if (!OpenClipboard(g_app.main)) {
        return;
    }
    EmptyClipboard();
    size_t bytes = (wcslen(wid) + 1) * sizeof(wchar_t);
    HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (mem != NULL) {
        void *p = GlobalLock(mem);
        if (p != NULL) {
            memcpy(p, wid, bytes);
            GlobalUnlock(mem);
        }
        /* Deu certo: o Windows passa a ser o dono da memória. Falhou: ainda é nossa. */
        if (p == NULL || SetClipboardData(CF_UNICODETEXT, mem) == NULL) {
            GlobalFree(mem);
        }
    }
    CloseClipboard();
    g_app.id_copied = true;
    InvalidateRect(g_app.main, &g_app.lay.ips_text, FALSE);
    SetTimer(g_app.main, TIMER_COPIED, 2500, NULL);
}

/* Área da moldura + o anel de foco, para redesenhar ao ganhar/perder foco. */
static void invalidate_frame(const RECT *frame)
{
    RECT r = *frame;
    InflateRect(&r, S(2), S(2));
    InvalidateRect(g_app.main, &r, FALSE);
}

static void main_on_command(HWND hwnd, WPARAM wp)
{
    const int id = LOWORD(wp), code = HIWORD(wp);
    switch (id) {
    case ID_TRAY_OPEN:
        main_show(true);
        break;
    case ID_TRAY_END:
    case ID_BTN_END:
        if (g_app.host != NULL) {
            rd_host_end_session(g_app.host);
        }
        break;
    case ID_TRAY_EXIT:
        main_exit();
        break;
    case ID_CHK_AUTOSTART:
        if (code == BN_CLICKED) {
            bool want = !ui_toggle_get(g_app.tog_autostart);
            if (!autostart_set(want)) {
                MessageBoxW(hwnd, L"Não foi possível alterar a inicialização com o Windows.",
                            L"RDesk", MB_OK | MB_ICONERROR);
            }
            ui_toggle_set(g_app.tog_autostart, autostart_enabled());   /* mostra o que ficou valendo */
        }
        break;
    case ID_CHK_UNATTENDED:
        if (code == BN_CLICKED) {
            main_toggle_unattended();
        }
        break;
    case ID_BTN_SETPW:
        main_set_password();
        break;
    case ID_BTN_COPY:
        main_copy_id();
        break;
    case ID_BTN_SERVER:
        main_configure_server();
        break;
    case ID_BTN_CONNECT:
    case IDOK:   /* Enter em qualquer campo */
        main_connect();
        break;
    case ID_EDIT_IP:
    case ID_EDIT_CONN_PW:
        if (code == EN_SETFOCUS || code == EN_KILLFOCUS) {
            invalidate_frame(id == ID_EDIT_IP ? &g_app.lay.frame_ip : &g_app.lay.frame_pw);
        }
        break;
    case ID_LIST_RECENT: {
        int sel = recent_selected();
        if (sel >= 0 && code == LBN_SELCHANGE) {
            recent_fill_ip(sel);          /* um clique: só preenche o IP */
        } else if (sel >= 0 && code == LBN_DBLCLK) {
            recent_fill_ip(sel);          /* dois cliques: conecta */
            main_connect();
        }
        break;
    }
    default:
        break;
    }
}

static LRESULT CALLBACK main_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_CREATE: {
        g_app.main = hwnd;
        /* Barra de título na mesma cor do fundo (Windows 11; o 10 ignora). */
        COLORREF caption = UI_BG;
        DwmSetWindowAttribute(hwnd, RD_DWMWA_CAPTION_COLOR, &caption, sizeof caption);
        main_create_controls(hwnd);
        if (tray_init(hwnd, WM_APP_TRAY)) {
            SendMessageW(hwnd, WM_SETICON, ICON_BIG, (LPARAM)tray_app_icon(true));
            SendMessageW(hwnd, WM_SETICON, ICON_SMALL, (LPARAM)tray_app_icon(false));
        }
        ui_toggle_set(g_app.tog_autostart, autostart_enabled());
        SetTimer(hwnd, TIMER_RECENT, 60 * 1000, NULL);
        return 0;
    }
    case WM_PAINT:
        main_paint(hwnd);
        return 0;
    case WM_ERASEBKGND:
        return 1;   /* o WM_PAINT pinta tudo (com buffer): apagar antes só faria piscar */
    case WM_DRAWITEM: {
        const DRAWITEMSTRUCT *dis = (const DRAWITEMSTRUCT *)lp;
        if (dis->CtlType == ODT_LISTBOX) {
            draw_recent_item(dis);
            return TRUE;
        }
        return ui_draw_button(dis) ? TRUE : FALSE;
    }
    case WM_MEASUREITEM: {
        MEASUREITEMSTRUCT *mis = (MEASUREITEMSTRUCT *)lp;
        if (mis->CtlType == ODT_LISTBOX) {
            mis->itemHeight = (UINT)S(60);
            return TRUE;
        }
        break;
    }
    case WM_CTLCOLOREDIT: {
        HDC hdc = (HDC)wp;
        SetTextColor(hdc, UI_TEXT);
        SetBkColor(hdc, UI_CARD);
        return (LRESULT)g_app.br_card;
    }
    case WM_CTLCOLORLISTBOX:
        return (LRESULT)g_app.br_card;
    case WM_CONTEXTMENU:
        if ((HWND)wp == g_app.list_recent) {
            main_recent_menu(lp);
            return 0;
        }
        break;
    case WM_VKEYTOITEM:
        /* Teclas na lista (LBS_WANTKEYBOARDINPUT): Delete remove a conexão. */
        if ((HWND)lp == g_app.list_recent && LOWORD(wp) == VK_DELETE) {
            int sel = recent_selected();
            if (sel >= 0) {
                recent_remove(sel);
            }
            return -2;   /* tratada: a lista não faz mais nada com ela */
        }
        return -1;       /* comportamento padrão (setas, Home, End...) */
    case WM_TIMER:
        if (wp == TIMER_COPIED) {
            KillTimer(hwnd, TIMER_COPIED);
            g_app.id_copied = false;
            InvalidateRect(hwnd, &g_app.lay.ips_text, FALSE);
        } else if (wp == TIMER_RECENT) {
            InvalidateRect(g_app.list_recent, NULL, FALSE);   /* "há 1 min" -> "há 2 min" */
        }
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
        main_on_command(hwnd, wp);
        return 0;
    case WM_APP_HOST_EVENT: {
        host_note *n = (host_note *)lp;   /* recebemos a posse da thread do host */
        main_on_host_event(n);
        free(n);
        return 0;
    }
    case WM_DESTROY:
        KillTimer(hwnd, TIMER_COPIED);
        KillTimer(hwnd, TIMER_RECENT);
        rd_host_stop(&g_app.host);   /* para o host antes de a janela sumir */
        EnumThreadWindows(GetCurrentThreadId(), close_viewer_cb, 0);
        tray_destroy();
        PostQuitMessage(0);
        return 0;
    case WM_NCDESTROY:
        /* Os controles filhos (que usam as fontes) já foram destruídos aqui. */
        ui_fonts_destroy(&g_app.fonts);
        if (g_app.br_card != NULL) {
            DeleteObject(g_app.br_card);
            g_app.br_card = NULL;
        }
        break;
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
    wc.hbrBackground = NULL;   /* fundo pintado no WM_PAINT */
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

    /* Conexões recentes: sem arquivo = lista vazia (primeira execução). */
    snprintf(g_app.server_path, sizeof g_app.server_path, "%s\\server.txt", dir);
    relay_load();

    snprintf(g_app.recent_path, sizeof g_app.recent_path, "%s\\recent.txt", dir);
    uint8_t *text = NULL;
    size_t len = 0;
    if (rd_fs_read_file(g_app.recent_path, RD_RECENT_MAX_FILE, &text, &len) == RD_OK) {
        rd_recent_parse(&g_app.recent, (const char *)text, len);
    }
    free(text);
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

    ui_init();   /* GDI+ (bordas suaves); se falhar, o visual só fica serrilhado */

    /* WS_CLIPCHILDREN: a pintura da janela não passa por cima dos controles
     * (sem isso eles piscariam a cada redesenho do fundo). */
    const DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;
    HWND hwnd = CreateWindowExW(0, MAIN_CLASS, L"RDesk", style, CW_USEDEFAULT, CW_USEDEFAULT, 100, 100,
                                NULL, NULL, inst, NULL);
    if (hwnd == NULL) {
        return 1;
    }
    /* Tamanho da janela calculado para a área interna desejada no DPI atual. */
    RECT r = { 0, 0, scale_px(hwnd, MAIN_W), scale_px(hwnd, MAIN_H) };
    AdjustWindowRectExForDpi(&r, style, FALSE, 0, GetDpiForWindow(hwnd));
    SetWindowPos(hwnd, NULL, 0, 0, r.right - r.left, r.bottom - r.top, SWP_NOMOVE | SWP_NOZORDER);

    rd_host_callbacks cb = { .consent = on_host_consent, .event = on_host_event,
                             .auth = on_host_auth, .user = NULL };
    rd_err err = rd_host_start(RD_DEFAULT_PORT, g_app.identity, &cb, &g_app.host);
    if (err == RD_OK) {
        main_set_status(ST_READY, READY_TITLE, READY_DETAIL);
    } else if (err == RD_ERR_BUSY) {
        /* Porta da rede local ocupada (ex.: outro RDesk aberto): ainda dá para
         * receber conexões pelo servidor, se houver um configurado. */
        rd_host_start(0, g_app.identity, &cb, &g_app.host);
        main_set_status(ST_WARN, L"Porta 47070 em uso",
                        g_app.relay_host[0] != '\0'
                            ? L"Outro RDesk aberto? Pela rede local não dá, mas este PC continua "
                              L"acessível pelo ID (servidor)."
                            : L"Outro RDesk aberto? Este PC não receberá conexões, mas ainda pode controlar outros.");
    } else {
        main_set_status(ST_OFF, L"Não recebe conexões", L"Não foi possível abrir a porta 47070 neste PC.");
    }
    relay_apply();   /* plantão no servidor, se configurado (padrão: não) */

    main_update_ua_controls();
    if (start_in_tray) {
        g_app.tray_hint_shown = true;   /* abriu sozinho no login: sem balão a cada boot */
    } else {
        ShowWindow(hwnd, show);
        UpdateWindow(hwnd);
        SetFocus(g_app.edit_ip);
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
    ui_shutdown();
    rd_crypto_cleanup();
    rd_net_cleanup();
    if (single != NULL) {
        CloseHandle(single);
    }
    return (int)msg.wParam;
}
