/*
 * Captura via DXGI Desktop Duplication (Windows 8+).
 *
 * A placa de vídeo já tem a imagem da tela pronta (é ela que compõe as
 * janelas). Em vez de a CPU copiar a tela pelo GDI, pedimos ao Windows uma
 * "duplicata" dessa imagem: AcquireNextFrame só devolve algo quando a tela
 * (ou o cursor) mudou, e a cópia para a memória da CPU é um único
 * CopyResource + Map. Em 1080p cai de ~20-30 ms (BitBlt) para poucos ms.
 *
 * Fluxo de um frame:
 *   AcquireNextFrame -> textura na GPU -> CopyResource para uma textura
 *   "staging" (legível pela CPU) -> Map -> copia as linhas para o DIB ->
 *   desenha o cursor -> ReleaseFrame.
 */
#define COBJMACROS
#include "capture_internal.h"

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <d3d11.h>
#include <dxgi1_2.h>

struct rd_capture_dxgi {
    ID3D11Device *dev;
    ID3D11DeviceContext *ctx;
    IDXGIOutput1 *output;
    IDXGIOutputDuplication *dup;    /* NULL = precisa recriar */
    ID3D11Texture2D *staging;       /* cópia legível pela CPU, mesmo tamanho da tela */
    POINT origin;                   /* canto da tela no desktop virtual (cursor) */
    rd_dib dib;
    bool have_frame;
};

/* Libera um ponteiro COM e zera (mesma ideia do ptr = NULL depois do free).
 * Macro, e não static inline, porque precisa funcionar com QUALQUER interface
 * COM (cada uma é um tipo diferente em C, e converter para IUnknown** violaria
 * a regra de aliasing). */
#define RD_RELEASE(p) do { if ((p) != NULL) { (p)->lpVtbl->Release(p); (p) = NULL; } } while (0)

/* Acha a saída (monitor) que começa em (x, y) no desktop virtual. Em
 * notebooks com duas GPUs cada tela pode estar num adaptador diferente. */
static rd_err rd_find_output(LONG x, LONG y, IDXGIAdapter1 **adapter_out, IDXGIOutput **output_out)
{
    IDXGIFactory1 *factory = NULL;
    if (FAILED(CreateDXGIFactory1(&IID_IDXGIFactory1, (void **)&factory))) {
        return RD_ERR_PLATFORM;
    }
    rd_err err = RD_ERR_PLATFORM;
    IDXGIAdapter1 *adapter = NULL;
    for (UINT a = 0; err != RD_OK && IDXGIFactory1_EnumAdapters1(factory, a, &adapter) == S_OK; a++) {
        IDXGIOutput *output = NULL;
        for (UINT o = 0; IDXGIAdapter1_EnumOutputs(adapter, o, &output) == S_OK; o++) {
            DXGI_OUTPUT_DESC desc;
            if (SUCCEEDED(IDXGIOutput_GetDesc(output, &desc)) && desc.AttachedToDesktop &&
                desc.DesktopCoordinates.left == x && desc.DesktopCoordinates.top == y) {
                *adapter_out = adapter;   /* posse dos dois passa para quem chamou */
                *output_out = output;
                adapter = NULL;
                err = RD_OK;
                break;
            }
            RD_RELEASE(output);
        }
        RD_RELEASE(adapter);
    }
    RD_RELEASE(factory);
    return err;
}

static void rd_dxgi_release_dup(rd_capture_dxgi *c)
{
    RD_RELEASE(c->dup);
    RD_RELEASE(c->staging);
    c->have_frame = false;
}

/* (Re)cria a duplicação. Falha na tela do UAC/bloqueio (outra área de trabalho)
 * e logo após uma troca de resolução; quem chama tenta de novo depois. */
static rd_err rd_dxgi_duplicate(rd_capture_dxgi *c)
{
    if (FAILED(IDXGIOutput1_DuplicateOutput(c->output, (IUnknown *)c->dev, &c->dup))) {
        c->dup = NULL;
        return RD_ERR_PLATFORM;
    }
    DXGI_OUTDUPL_DESC dd;
    IDXGIOutputDuplication_GetDesc(c->dup, &dd);
    if (dd.Rotation != DXGI_MODE_ROTATION_IDENTITY && dd.Rotation != DXGI_MODE_ROTATION_UNSPECIFIED) {
        rd_dxgi_release_dup(c);   /* monitor girado: o GDI já entrega a imagem na orientação certa */
        return RD_ERR_PLATFORM;
    }
    DXGI_OUTPUT_DESC od;
    IDXGIOutput1_GetDesc(c->output, &od);
    c->origin.x = od.DesktopCoordinates.left;
    c->origin.y = od.DesktopCoordinates.top;
    return RD_OK;
}

rd_err rd_capture_dxgi_create(const rd_monitor_info *mon, rd_capture_dxgi **out)
{
    rd_capture_dxgi *c = calloc(1, sizeof *c);
    if (c == NULL) {
        return RD_ERR_NO_MEMORY;
    }
    IDXGIAdapter1 *adapter = NULL;
    IDXGIOutput *output = NULL;
    rd_err err = rd_find_output(mon->x, mon->y, &adapter, &output);
    if (err == RD_OK) {
        /* Adaptador explícito exige DRIVER_TYPE_UNKNOWN (regra do D3D11). */
        HRESULT hr = D3D11CreateDevice((IDXGIAdapter *)adapter, D3D_DRIVER_TYPE_UNKNOWN, NULL,
                                       D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION,
                                       &c->dev, NULL, &c->ctx);
        if (FAILED(hr) ||
            FAILED(IDXGIOutput_QueryInterface(output, &IID_IDXGIOutput1, (void **)&c->output))) {
            err = RD_ERR_PLATFORM;
        }
    }
    RD_RELEASE(output);
    RD_RELEASE(adapter);
    if (err == RD_OK) {
        err = rd_dxgi_duplicate(c);   /* falha aqui = sem DXGI nesta máquina/sessão */
    }
    if (err != RD_OK) {
        rd_capture_dxgi_destroy(&c);
        return err;
    }
    *out = c;
    return RD_OK;
}

void rd_capture_dxgi_destroy(rd_capture_dxgi **cap)
{
    if (cap == NULL || *cap == NULL) {
        return;
    }
    rd_capture_dxgi *c = *cap;
    rd_dxgi_release_dup(c);
    RD_RELEASE(c->output);
    RD_RELEASE(c->ctx);
    RD_RELEASE(c->dev);
    rd_dib_free(&c->dib);
    free(c);
    *cap = NULL;
}

/* Cria (ou recria, se o tamanho mudou) a textura staging do tamanho da tela. */
static rd_err rd_dxgi_ensure_staging(rd_capture_dxgi *c, const D3D11_TEXTURE2D_DESC *src)
{
    if (c->staging != NULL) {
        D3D11_TEXTURE2D_DESC cur;
        ID3D11Texture2D_GetDesc(c->staging, &cur);
        if (cur.Width == src->Width && cur.Height == src->Height && cur.Format == src->Format) {
            return RD_OK;
        }
        RD_RELEASE(c->staging);
    }
    D3D11_TEXTURE2D_DESC d = *src;
    d.Usage = D3D11_USAGE_STAGING;
    d.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
    d.BindFlags = 0;
    d.MiscFlags = 0;
    d.MipLevels = 1;
    d.ArraySize = 1;
    d.SampleDesc.Count = 1;
    d.SampleDesc.Quality = 0;
    return SUCCEEDED(ID3D11Device_CreateTexture2D(c->dev, &d, NULL, &c->staging)) ? RD_OK
                                                                                  : RD_ERR_NO_MEMORY;
}

/* Copia a textura staging para o DIB (as linhas da GPU têm padding: RowPitch). */
static rd_err rd_dxgi_readback(rd_capture_dxgi *c)
{
    D3D11_TEXTURE2D_DESC d;
    ID3D11Texture2D_GetDesc(c->staging, &d);
    rd_err err = rd_dib_ensure(&c->dib, d.Width, d.Height);
    if (err != RD_OK) {
        return err;
    }
    D3D11_MAPPED_SUBRESOURCE m;
    if (FAILED(ID3D11DeviceContext_Map(c->ctx, (ID3D11Resource *)c->staging, 0, D3D11_MAP_READ, 0, &m))) {
        return RD_ERR_PLATFORM;
    }
    const size_t row = (size_t)d.Width * 4;
    for (UINT y = 0; y < d.Height; y++) {
        memcpy(c->dib.pixels + y * row, (const uint8_t *)m.pData + (size_t)y * m.RowPitch, row);
    }
    ID3D11DeviceContext_Unmap(c->ctx, (ID3D11Resource *)c->staging, 0);
    return RD_OK;
}

rd_err rd_capture_dxgi_frame(rd_capture_dxgi *c, rd_frame *out)
{
    if (c->dup == NULL && rd_dxgi_duplicate(c) != RD_OK) {
        return RD_ERR_PLATFORM;
    }
    DXGI_OUTDUPL_FRAME_INFO info;
    IDXGIResource *res = NULL;
    /* Timeout 0: não espera. "Nada mudou" = devolvemos o último frame. */
    HRESULT hr = IDXGIOutputDuplication_AcquireNextFrame(c->dup, 0, &info, &res);
    if (hr == DXGI_ERROR_WAIT_TIMEOUT) {
        if (!c->have_frame) {
            return RD_ERR_EMPTY;   /* ainda sem imagem confiável: quem chama usa o GDI */
        }
        rd_dib_to_frame(&c->dib, out);
        return RD_OK;
    }
    if (FAILED(hr)) {
        /* ACCESS_LOST: resolução mudou, tela do UAC, troca de usuário... */
        rd_dxgi_release_dup(c);
        return RD_ERR_PLATFORM;
    }

    /*
     * Logo depois do DuplicateOutput, se nada na tela mudou, o Windows entrega
     * um frame SEM imagem (LastPresentTime == 0) cuja textura vem PRETA. Só
     * confiamos na textura depois do primeiro "present" real; até lá, quem
     * chama usa o GDI. Sem isso, com a tela parada, o viewer veria preto até
     * algo mudar (bug encontrado no teste de integração).
     */
    if (info.LastPresentTime.QuadPart == 0 && !c->have_frame) {
        RD_RELEASE(res);
        IDXGIOutputDuplication_ReleaseFrame(c->dup);
        return RD_ERR_EMPTY;
    }

    rd_err err = RD_OK;
    /* LastPresentTime == 0: só o cursor mexeu; a staging já tem a imagem atual. */
    if (info.LastPresentTime.QuadPart != 0 || c->staging == NULL) {
        ID3D11Texture2D *tex = NULL;
        if (FAILED(IDXGIResource_QueryInterface(res, &IID_ID3D11Texture2D, (void **)&tex))) {
            err = RD_ERR_PLATFORM;
        } else {
            D3D11_TEXTURE2D_DESC d;
            ID3D11Texture2D_GetDesc(tex, &d);
            if ((err = rd_dxgi_ensure_staging(c, &d)) == RD_OK) {
                ID3D11DeviceContext_CopyResource(c->ctx, (ID3D11Resource *)c->staging,
                                                 (ID3D11Resource *)tex);
            }
            RD_RELEASE(tex);
        }
    }
    RD_RELEASE(res);
    if (err == RD_OK) {
        err = rd_dxgi_readback(c);   /* a cada frame: o cursor antigo some do DIB */
    }
    IDXGIOutputDuplication_ReleaseFrame(c->dup);   /* devolve o frame logo: o Windows continua compondo */
    if (err != RD_OK) {
        return err;
    }
    rd_dib_draw_cursor(&c->dib, c->origin.x, c->origin.y);
    rd_dib_to_frame(&c->dib, out);
    c->have_frame = true;
    return RD_OK;
}
