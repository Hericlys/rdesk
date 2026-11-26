/*
 * H.264 via Media Foundation (MFT = "Media Foundation Transform").
 *
 * Um MFT é uma caixa com uma entrada e uma saída: ProcessInput(amostra) e
 * ProcessOutput(amostra). Há dois sabores:
 *   - síncrono (encoder de software da Microsoft, decoder): chamamos e pronto;
 *   - assíncrono (encoders de HARDWARE): o MFT avisa por EVENTOS quando quer
 *     entrada (METransformNeedInput) e quando tem saída (METransformHaveOutput).
 * Os dois caminhos ficam escondidos atrás da mesma rd_h264_enc_encode().
 *
 * Memória: as amostras de entrada/saída são alocadas na criação e
 * reutilizadas; no caminho quente só copiamos bytes (o buffer de entrada do
 * decoder cresce apenas quando chega um frame maior que todos os anteriores).
 */
#define COBJMACROS
#include "rd/platform/h264.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <codecapi.h>
#include <mfapi.h>
#include <mferror.h>
#include <mfidl.h>
#include <mftransform.h>
#include <strmif.h>

#include "rd/base/log.h"
#include "rd/codec/color.h"
#include "rd/platform/thread.h"

/* Registra a etapa que falhou com o HRESULT: drivers de vídeo recusam
 * configurações por motivos variados e sem isto o diagnóstico é às cegas. */
static bool rd_mf_ok(HRESULT hr, const char *step)
{
    if (FAILED(hr)) {
        rd_log_write(RD_LOG_WARN, "h264", "%s failed: 0x%08lx", step, (unsigned long)hr);
        return false;
    }
    return true;
}

/* Macro (não static inline) porque serve para qualquer interface COM: cada uma é
 * um tipo diferente em C e converter para IUnknown** violaria a regra de aliasing. */
#define RD_RELEASE(p) do { if ((p) != NULL) { (p)->lpVtbl->Release(p); (p) = NULL; } } while (0)

/* GUIDs das propriedades de codec (codecapi.h só os declara; definimos aqui). */
static const GUID RD_CAPI_LOW_LATENCY =
    { 0x9c27891a, 0xed7a, 0x40e1, { 0x88, 0xe8, 0xb2, 0x27, 0x27, 0xa0, 0x24, 0xee } };
static const GUID RD_CAPI_RATE_CONTROL =
    { 0x1c0608e9, 0x370c, 0x4710, { 0x8a, 0x58, 0xcb, 0x61, 0x81, 0xc4, 0x24, 0x23 } };
static const GUID RD_CAPI_MEAN_BITRATE =
    { 0xf7222374, 0x2144, 0x4815, { 0xb5, 0x50, 0xa3, 0x7f, 0x8e, 0x12, 0xee, 0x52 } };
static const GUID RD_CAPI_GOP_SIZE =
    { 0x95f31b26, 0x95a4, 0x41aa, { 0x93, 0x03, 0x24, 0x6a, 0x7f, 0xc6, 0xee, 0xf1 } };
static const GUID RD_CAPI_B_FRAMES =
    { 0x8d390aac, 0xdc5c, 0x4200, { 0xb5, 0x7f, 0x81, 0x4d, 0x04, 0xba, 0xba, 0xb2 } };
static const GUID RD_CAPI_FORCE_KEY =
    { 0x398c1b98, 0x8353, 0x475a, { 0x9e, 0xf2, 0x8f, 0x26, 0x5d, 0x26, 0x03, 0x45 } };

enum {
    RD_IN_POOL = 4,               /* amostras de entrada em rodízio (ver encode) */
    RD_ASYNC_WAIT_MS = 200,       /* espera máxima por um evento do encoder de HW */
    RD_NAME_MAX = 128
};

/* --- mfplat.dll carregada sob demanda --------------------------------------
 * As edições "N" do Windows 10/11 (vendidas na Europa) vêm SEM Media
 * Foundation. Se importássemos a DLL direto, o rdesk.exe nem abriria nelas.
 * Carregando na hora, a falta da DLL vira só "sem H.264": a sessão segue com
 * tiles. LOAD_LIBRARY_SEARCH_SYSTEM32: só a cópia do System32, nunca uma
 * mfplat.dll plantada na pasta do programa (DLL hijacking). */
typedef struct rd_mf_api {
    HRESULT (WINAPI *startup)(ULONG, DWORD);
    HRESULT (WINAPI *shutdown)(void);
    HRESULT (WINAPI *create_media_type)(IMFMediaType **);
    HRESULT (WINAPI *create_sample)(IMFSample **);
    HRESULT (WINAPI *create_memory_buffer)(DWORD, IMFMediaBuffer **);
    HRESULT (WINAPI *tenum_ex)(GUID, UINT32, const MFT_REGISTER_TYPE_INFO *,
                               const MFT_REGISTER_TYPE_INFO *, IMFActivate ***, UINT32 *);
} rd_mf_api;

static rd_mf_api g_mf;                              /* escrito só dentro do InitOnce */
static bool g_mf_ok;
static INIT_ONCE g_mf_once = INIT_ONCE_STATIC_INIT;

/* GetProcAddress devolve um ponteiro de função "genérico"; o cast passa por
 * void(*)(void), o curinga aceito pelo -Wcast-function-type. */
typedef void (*rd_any_fn)(void);

static BOOL CALLBACK rd_mf_load(PINIT_ONCE once, PVOID param, PVOID *ctx)
{
    (void)once;
    (void)param;
    (void)ctx;
    HMODULE m = LoadLibraryExW(L"mfplat.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (m == NULL) {
        rd_log_write(RD_LOG_WARN, "h264", "mfplat.dll not found (Windows N edition?)");
        return TRUE;
    }
    g_mf.startup = (HRESULT (WINAPI *)(ULONG, DWORD))(rd_any_fn)GetProcAddress(m, "MFStartup");
    g_mf.shutdown = (HRESULT (WINAPI *)(void))(rd_any_fn)GetProcAddress(m, "MFShutdown");
    g_mf.create_media_type =
        (HRESULT (WINAPI *)(IMFMediaType **))(rd_any_fn)GetProcAddress(m, "MFCreateMediaType");
    g_mf.create_sample = (HRESULT (WINAPI *)(IMFSample **))(rd_any_fn)GetProcAddress(m, "MFCreateSample");
    g_mf.create_memory_buffer =
        (HRESULT (WINAPI *)(DWORD, IMFMediaBuffer **))(rd_any_fn)GetProcAddress(m, "MFCreateMemoryBuffer");
    g_mf.tenum_ex = (HRESULT (WINAPI *)(GUID, UINT32, const MFT_REGISTER_TYPE_INFO *,
                                        const MFT_REGISTER_TYPE_INFO *, IMFActivate ***, UINT32 *))
                        (rd_any_fn)GetProcAddress(m, "MFTEnumEx");
    g_mf_ok = g_mf.startup && g_mf.shutdown && g_mf.create_media_type && g_mf.create_sample &&
              g_mf.create_memory_buffer && g_mf.tenum_ex;
    /* A DLL fica carregada até o fim do processo (de propósito: os ponteiros
     * acima precisam continuar válidos). */
    return TRUE;
}

/* --- COM / Media Foundation por thread ----------------------------------- */

typedef struct rd_mf_scope {
    bool com_uninit;   /* só desfaz o CoInitialize se fomos nós que fizemos */
    bool mf_started;
} rd_mf_scope;

static rd_err rd_mf_begin(rd_mf_scope *s)
{
    InitOnceExecuteOnce(&g_mf_once, rd_mf_load, NULL, NULL);   /* thread-safe, uma vez só */
    if (!g_mf_ok) {
        return RD_ERR_PLATFORM;
    }
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    s->com_uninit = SUCCEEDED(hr);   /* S_FALSE (já iniciado) também precisa do par */
    if (FAILED(hr) && hr != RPC_E_CHANGED_MODE) {
        return RD_ERR_PLATFORM;
    }
    /* MFStartup/MFShutdown contam referências: cada objeto faz o seu par. */
    s->mf_started = SUCCEEDED(g_mf.startup(MF_VERSION, MFSTARTUP_LITE));
    return s->mf_started ? RD_OK : RD_ERR_PLATFORM;
}

static void rd_mf_end(rd_mf_scope *s)
{
    if (s->mf_started) {
        g_mf.shutdown();
    }
    if (s->com_uninit) {
        CoUninitialize();
    }
    s->mf_started = s->com_uninit = false;
}

static HRESULT rd_set_pair(IMFMediaType *t, REFGUID key, UINT32 hi, UINT32 lo)
{
    return IMFMediaType_SetUINT64(t, key, ((UINT64)hi << 32) | lo);
}

static void rd_capi_u4(ICodecAPI *api, const GUID *key, UINT32 val)
{
    if (api != NULL) {
        VARIANT v;
        VariantInit(&v);
        V_VT(&v) = VT_UI4;
        V_UI4(&v) = val;
        ICodecAPI_SetValue(api, key, &v);   /* opcional: nem todo encoder suporta tudo */
    }
}

static void rd_capi_bool(ICodecAPI *api, const GUID *key, bool val)
{
    if (api != NULL) {
        VARIANT v;
        VariantInit(&v);
        V_VT(&v) = VT_BOOL;
        V_BOOL(&v) = val ? VARIANT_TRUE : VARIANT_FALSE;
        ICodecAPI_SetValue(api, key, &v);
    }
}

static rd_err rd_new_sample(DWORD size, IMFSample **sample, IMFMediaBuffer **buf)
{
    *sample = NULL;
    *buf = NULL;
    if (FAILED(g_mf.create_sample(sample)) || FAILED(g_mf.create_memory_buffer(size, buf)) ||
        FAILED(IMFSample_AddBuffer(*sample, *buf))) {
        RD_RELEASE(*buf);
        RD_RELEASE(*sample);
        return RD_ERR_NO_MEMORY;
    }
    return RD_OK;
}

static rd_err rd_fill_buffer(IMFMediaBuffer *buf, const uint8_t *data, size_t len)
{
    BYTE *dst = NULL;
    DWORD max = 0;
    if (FAILED(IMFMediaBuffer_Lock(buf, &dst, &max, NULL))) {
        return RD_ERR_PLATFORM;
    }
    rd_err err = RD_ERR_FULL;
    if (len <= max) {
        memcpy(dst, data, len);
        err = RD_OK;
    }
    IMFMediaBuffer_Unlock(buf);
    if (err == RD_OK) {
        IMFMediaBuffer_SetCurrentLength(buf, (DWORD)len);
    }
    return err;
}

/* ========================================================================= */
/* Encoder                                                                   */
/* ========================================================================= */

/*
 * Ouvinte de eventos do MFT assíncrono: um objeto COM mínimo (IMFAsyncCallback)
 * que o Media Foundation chama numa thread DELE a cada evento. Ele só conta
 * os eventos (atômicos) e acorda quem espera via um evento do Windows.
 * Assim a espera não gira a CPU nem depende da granularidade do Sleep()
 * (que no Windows pode ser de ~15 ms).
 *
 * Vida útil: é contado por referência (COM). O encoder tem uma referência e
 * o MF outra enquanto há um BeginGetEvent pendente; por isso ele é separado
 * do rd_h264_enc: um callback atrasado nunca toca memória já liberada.
 */
typedef struct rd_evt_cb {
    IMFAsyncCallback iface;           /* PRIMEIRO campo: o ponteiro COM aponta aqui */
    atomic_long refs;
    IMFMediaEventGenerator *gen;
    HANDLE signal;                    /* evento auto-reset: "chegou algo" */
    atomic_int need_input, have_output;
    atomic_bool failed, stopping;
} rd_evt_cb;

static rd_evt_cb *rd_cb_from(IMFAsyncCallback *iface)
{
    return (rd_evt_cb *)(void *)iface;   /* iface é o 1º campo: mesmo endereço */
}

static ULONG STDMETHODCALLTYPE rd_cb_addref(IMFAsyncCallback *iface)
{
    return (ULONG)atomic_fetch_add(&rd_cb_from(iface)->refs, 1) + 1;
}

static ULONG STDMETHODCALLTYPE rd_cb_release(IMFAsyncCallback *iface)
{
    rd_evt_cb *cb = rd_cb_from(iface);
    long left = atomic_fetch_sub(&cb->refs, 1) - 1;
    if (left == 0) {
        RD_RELEASE(cb->gen);
        CloseHandle(cb->signal);
        free(cb);
    }
    return (ULONG)left;
}

static HRESULT STDMETHODCALLTYPE rd_cb_query(IMFAsyncCallback *iface, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMFAsyncCallback)) {
        rd_cb_addref(iface);
        *out = iface;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}

static HRESULT STDMETHODCALLTYPE rd_cb_params(IMFAsyncCallback *iface, DWORD *flags, DWORD *queue)
{
    (void)iface;
    (void)flags;
    (void)queue;
    return E_NOTIMPL;   /* = fila de trabalho padrão do MF */
}

static HRESULT STDMETHODCALLTYPE rd_cb_invoke(IMFAsyncCallback *iface, IMFAsyncResult *res)
{
    rd_evt_cb *cb = rd_cb_from(iface);
    IMFMediaEvent *ev = NULL;
    if (FAILED(IMFMediaEventGenerator_EndGetEvent(cb->gen, res, &ev))) {
        atomic_store(&cb->failed, true);   /* inclui MF_E_SHUTDOWN no destroy: não rearma */
        SetEvent(cb->signal);
        return S_OK;
    }
    MediaEventType type = MEUnknown;
    IMFMediaEvent_GetType(ev, &type);
    RD_RELEASE(ev);
    if (type == METransformNeedInput) {
        atomic_fetch_add(&cb->need_input, 1);
    } else if (type == METransformHaveOutput) {
        atomic_fetch_add(&cb->have_output, 1);
    }
    SetEvent(cb->signal);
    if (!atomic_load(&cb->stopping) &&
        FAILED(IMFMediaEventGenerator_BeginGetEvent(cb->gen, iface, NULL))) {
        atomic_store(&cb->failed, true);
        SetEvent(cb->signal);
    }
    return S_OK;
}

static IMFAsyncCallbackVtbl RD_CB_VTBL = {
    rd_cb_query, rd_cb_addref, rd_cb_release, rd_cb_params, rd_cb_invoke
};

/* Cria o ouvinte e já pede o primeiro evento. Posse: o chamador tem 1 referência. */
static rd_err rd_cb_create(IMFTransform *mft, rd_evt_cb **out)
{
    rd_evt_cb *cb = calloc(1, sizeof *cb);
    if (cb == NULL) {
        return RD_ERR_NO_MEMORY;
    }
    cb->iface.lpVtbl = &RD_CB_VTBL;
    atomic_init(&cb->refs, 1);
    atomic_init(&cb->need_input, 0);
    atomic_init(&cb->have_output, 0);
    atomic_init(&cb->failed, false);
    atomic_init(&cb->stopping, false);
    cb->signal = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (cb->signal == NULL ||
        FAILED(IMFTransform_QueryInterface(mft, &IID_IMFMediaEventGenerator, (void **)&cb->gen)) ||
        !rd_mf_ok(IMFMediaEventGenerator_BeginGetEvent(cb->gen, &cb->iface, NULL), "BeginGetEvent")) {
        rd_cb_release(&cb->iface);
        return RD_ERR_PLATFORM;
    }
    *out = cb;
    return RD_OK;
}

struct rd_h264_enc {
    rd_mf_scope scope;
    IMFActivate *act;                 /* mantido para ShutdownObject (exigido pelo HW) */
    IMFTransform *mft;
    rd_evt_cb *events;                /* != NULL: MFT assíncrono (hardware) */
    ICodecAPI *codec;
    bool hw;
    bool provides_samples;            /* o MFT aloca a amostra de saída */
    IMFSample *in[RD_IN_POOL];
    IMFMediaBuffer *in_buf[RD_IN_POOL];
    unsigned in_next;
    IMFSample *out_sample;            /* se !provides_samples */
    IMFMediaBuffer *out_buf;
    uint32_t w, h;
    LONGLONG pts, duration;           /* em unidades de 100 ns (padrão do MF) */
    bool async;
    char name[RD_NAME_MAX];
};

/*
 * Tipo de entrada NV12. Partimos do tipo que o PRÓPRIO encoder oferece
 * (GetInputAvailableType), que já vem com os atributos que ele exige, e só
 * ajustamos tamanho e fps. Montar o tipo do zero falha em alguns encoders
 * (MF_E_INVALIDMEDIATYPE) por causa de um atributo a mais ou a menos.
 */
static rd_err rd_enc_input_type(rd_h264_enc *e, const rd_h264_enc_params *p)
{
    for (DWORD i = 0;; i++) {
        IMFMediaType *t = NULL;
        if (!rd_mf_ok(IMFTransform_GetInputAvailableType(e->mft, 0, i, &t),
                      "encoder GetInputAvailableType")) {
            return RD_ERR_PLATFORM;
        }
        GUID sub;
        bool nv12 = SUCCEEDED(IMFMediaType_GetGUID(t, &MF_MT_SUBTYPE, &sub)) &&
                    IsEqualGUID(&sub, &MFVideoFormat_NV12);
        bool ok = false;
        if (nv12) {
            rd_set_pair(t, &MF_MT_FRAME_SIZE, p->width, p->height);
            rd_set_pair(t, &MF_MT_FRAME_RATE, p->fps, 1);
            rd_set_pair(t, &MF_MT_PIXEL_ASPECT_RATIO, 1, 1);
            IMFMediaType_SetUINT32(t, &MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
            ok = rd_mf_ok(IMFTransform_SetInputType(e->mft, 0, t, 0), "encoder SetInputType");
        }
        RD_RELEASE(t);
        if (nv12) {
            return ok ? RD_OK : RD_ERR_PLATFORM;
        }
    }
}

static rd_err rd_enc_types(rd_h264_enc *e, const rd_h264_enc_params *p)
{
    /* Encoders exigem o tipo de SAÍDA antes do de entrada. */
    IMFMediaType *out = NULL;
    rd_err err = RD_ERR_PLATFORM;
    if (FAILED(g_mf.create_media_type(&out))) {
        goto done;
    }
    IMFMediaType_SetGUID(out, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
    IMFMediaType_SetGUID(out, &MF_MT_SUBTYPE, &MFVideoFormat_H264);
    IMFMediaType_SetUINT32(out, &MF_MT_AVG_BITRATE, p->bitrate_kbps * 1000u);
    IMFMediaType_SetUINT32(out, &MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
    IMFMediaType_SetUINT32(out, &MF_MT_MPEG2_PROFILE, eAVEncH264VProfile_Main);
    rd_set_pair(out, &MF_MT_FRAME_SIZE, p->width, p->height);
    rd_set_pair(out, &MF_MT_FRAME_RATE, p->fps, 1);
    rd_set_pair(out, &MF_MT_PIXEL_ASPECT_RATIO, 1, 1);
    if (!rd_mf_ok(IMFTransform_SetOutputType(e->mft, 0, out, 0), "encoder SetOutputType")) {
        goto done;
    }

    err = rd_enc_input_type(e, p);
done:
    RD_RELEASE(out);
    return err;
}

/* Tenta montar o encoder a partir de um "activate" (um encoder disponível). */
static rd_err rd_enc_try(rd_h264_enc *e, IMFActivate *act, const rd_h264_enc_params *p, bool hw)
{
    if (!rd_mf_ok(IMFActivate_ActivateObject(act, &IID_IMFTransform, (void **)&e->mft),
                  "encoder ActivateObject")) {
        return RD_ERR_PLATFORM;
    }
    e->act = act;
    IMFActivate_AddRef(act);
    e->hw = hw;

    WCHAR *wname = NULL;
    UINT32 wlen = 0;
    if (SUCCEEDED(IMFActivate_GetAllocatedString(act, &MFT_FRIENDLY_NAME_Attribute, &wname, &wlen))) {
        WideCharToMultiByte(CP_UTF8, 0, wname, -1, e->name, RD_NAME_MAX, NULL, NULL);
        CoTaskMemFree(wname);
    }

    IMFAttributes *attrs = NULL;
    if (SUCCEEDED(IMFTransform_GetAttributes(e->mft, &attrs))) {
        UINT32 is_async = 0;
        if (SUCCEEDED(IMFAttributes_GetUINT32(attrs, &MF_TRANSFORM_ASYNC, &is_async)) && is_async) {
            /* Destrava o MFT assíncrono: sem isto ele recusa qualquer chamada. */
            IMFAttributes_SetUINT32(attrs, &MF_TRANSFORM_ASYNC_UNLOCK, TRUE);
            e->async = true;
        }
        IMFAttributes_SetUINT32(attrs, &MF_LOW_LATENCY, TRUE);
        RD_RELEASE(attrs);
    }

    /* Propriedades de codec ANTES dos tipos (alguns encoders só aceitam assim). */
    IMFTransform_QueryInterface(e->mft, &IID_ICodecAPI, (void **)&e->codec);
    rd_capi_bool(e->codec, &RD_CAPI_LOW_LATENCY, true);       /* sem fila: 1 entra, 1 sai */
    rd_capi_u4(e->codec, &RD_CAPI_RATE_CONTROL, eAVEncCommonRateControlMode_CBR);
    rd_capi_u4(e->codec, &RD_CAPI_MEAN_BITRATE, p->bitrate_kbps * 1000u);
    rd_capi_u4(e->codec, &RD_CAPI_B_FRAMES, 0);                /* B-frames = atraso */
    /* Keyframe periódico a cada 30 s só como seguro; os normais são sob pedido. */
    rd_capi_u4(e->codec, &RD_CAPI_GOP_SIZE, p->fps * 30u);

    rd_err err = rd_enc_types(e, p);
    if (err != RD_OK) {
        return err;
    }
    MFT_OUTPUT_STREAM_INFO osi;
    if (!rd_mf_ok(IMFTransform_GetOutputStreamInfo(e->mft, 0, &osi), "encoder GetOutputStreamInfo")) {
        return RD_ERR_PLATFORM;
    }
    e->provides_samples = (osi.dwFlags & (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES |
                                          MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES)) != 0;
    if (!e->provides_samples) {
        /* Um frame H.264 não passa do tamanho do NV12 cru na prática; folga extra. */
        DWORD size = (DWORD)rd_nv12_size(p->width, p->height) + 65536u;
        if (osi.cbSize > size) {
            size = osi.cbSize;
        }
        if ((err = rd_new_sample(size, &e->out_sample, &e->out_buf)) != RD_OK) {
            return err;
        }
    }
    for (int i = 0; i < RD_IN_POOL; i++) {
        if ((err = rd_new_sample((DWORD)rd_nv12_size(p->width, p->height), &e->in[i],
                                 &e->in_buf[i])) != RD_OK) {
            return err;
        }
    }
    /* O ouvinte entra ANTES do início do stream: os primeiros NeedInput chegam logo. */
    if (e->async && (err = rd_cb_create(e->mft, &e->events)) != RD_OK) {
        return err;
    }
    if (!rd_mf_ok(IMFTransform_ProcessMessage(e->mft, MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0),
                  "encoder BEGIN_STREAMING") ||
        !rd_mf_ok(IMFTransform_ProcessMessage(e->mft, MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0),
                  "encoder START_OF_STREAM")) {
        return RD_ERR_PLATFORM;
    }
    return RD_OK;
}

/* Desfaz rd_enc_try (para tentar o próximo encoder), mantendo o escopo COM/MF. */
static void rd_enc_reset(rd_h264_enc *e)
{
    for (int i = 0; i < RD_IN_POOL; i++) {
        RD_RELEASE(e->in_buf[i]);
        RD_RELEASE(e->in[i]);
    }
    RD_RELEASE(e->out_buf);
    RD_RELEASE(e->out_sample);
    RD_RELEASE(e->codec);
    if (e->events != NULL) {
        atomic_store(&e->events->stopping, true);   /* o ouvinte para de se rearmar */
    }
    RD_RELEASE(e->mft);
    if (e->act != NULL) {
        /* Shutdown encerra a fila de eventos: o BeginGetEvent pendente volta com
         * erro e o MF solta a referência dele ao ouvinte. */
        IMFActivate_ShutdownObject(e->act);
        RD_RELEASE(e->act);
    }
    if (e->events != NULL) {
        rd_cb_release(&e->events->iface);   /* a nossa referência; libera quando a do MF sair */
        e->events = NULL;
    }
    e->hw = false;
    e->async = false;
    e->name[0] = '\0';
}

/* Percorre os encoders de uma categoria (HW ou SW) até um aceitar a configuração. */
static rd_err rd_enc_pick(rd_h264_enc *e, const rd_h264_enc_params *p, UINT32 flags, bool hw)
{
    MFT_REGISTER_TYPE_INFO in = { MFMediaType_Video, MFVideoFormat_NV12 };
    MFT_REGISTER_TYPE_INFO out = { MFMediaType_Video, MFVideoFormat_H264 };
    IMFActivate **acts = NULL;
    UINT32 n = 0;
    if (FAILED(g_mf.tenum_ex(MFT_CATEGORY_VIDEO_ENCODER, flags | MFT_ENUM_FLAG_SORTANDFILTER, &in, &out,
                         &acts, &n))) {
        return RD_ERR_PLATFORM;
    }
    rd_err err = RD_ERR_PLATFORM;
    for (UINT32 i = 0; i < n; i++) {
        if (err != RD_OK) {
            err = rd_enc_try(e, acts[i], p, hw);
            if (err != RD_OK) {
                rd_enc_reset(e);
            }
        }
        IMFActivate_Release(acts[i]);
    }
    CoTaskMemFree(acts);
    return err;
}

rd_err rd_h264_enc_create(const rd_h264_enc_params *p, rd_h264_enc **out)
{
    if (p == NULL || out == NULL || p->width == 0 || p->height == 0 || (p->width | p->height) & 1u ||
        p->fps == 0 || p->bitrate_kbps == 0) {
        return RD_ERR_INVALID_ARG;
    }
    *out = NULL;
    rd_h264_enc *e = calloc(1, sizeof *e);
    if (e == NULL) {
        return RD_ERR_NO_MEMORY;
    }
    e->w = p->width;
    e->h = p->height;
    e->duration = 10000000LL / p->fps;
    rd_err err = rd_mf_begin(&e->scope);
    if (err == RD_OK) {
        err = RD_ERR_PLATFORM;
        if (p->allow_hw && getenv("RDESK_H264_SW") == NULL) {
            err = rd_enc_pick(e, p, MFT_ENUM_FLAG_HARDWARE, true);
        }
        if (err != RD_OK) {
            err = rd_enc_pick(e, p, MFT_ENUM_FLAG_SYNCMFT, false);
        }
    }
    if (err != RD_OK) {
        rd_h264_enc_destroy(&e);
        return err;
    }
    *out = e;
    return RD_OK;
}

void rd_h264_enc_destroy(rd_h264_enc **enc)
{
    if (enc == NULL || *enc == NULL) {
        return;
    }
    rd_h264_enc *e = *enc;
    if (e->mft != NULL) {
        IMFTransform_ProcessMessage(e->mft, MFT_MESSAGE_COMMAND_FLUSH, 0);
    }
    rd_enc_reset(e);
    rd_mf_end(&e->scope);
    free(e);
    *enc = NULL;
}

bool rd_h264_enc_is_hw(const rd_h264_enc *enc)
{
    return enc != NULL && enc->hw;
}

const char *rd_h264_enc_name(const rd_h264_enc *enc)
{
    return enc != NULL ? enc->name : "";
}

/* Espera o contador `want` (NeedInput/HaveOutput) ficar > 0 e o consome.
 * Dorme no evento do Windows (sem girar a CPU) e com prazo: nunca travamos
 * para sempre esperando um driver de vídeo que não responde. */
static rd_err rd_enc_wait(rd_evt_cb *cb, atomic_int *want)
{
    uint64_t deadline = rd_time_ms() + RD_ASYNC_WAIT_MS;
    for (;;) {
        int n = atomic_load(want);
        if (n > 0) {
            if (atomic_compare_exchange_weak(want, &n, n - 1)) {
                return RD_OK;
            }
            continue;   /* outro evento mexeu no contador: tenta de novo */
        }
        if (atomic_load(&cb->failed)) {
            return RD_ERR_PLATFORM;
        }
        uint64_t now = rd_time_ms();
        if (now >= deadline) {
            return RD_ERR_TIMEOUT;
        }
        WaitForSingleObject(cb->signal, (DWORD)(deadline - now));
    }
}

/* Tira UMA amostra de saída do MFT e copia o bitstream para `out`. */
static rd_err rd_enc_take_output(rd_h264_enc *e, uint8_t *out, size_t cap, size_t *out_len,
                                 bool *is_key)
{
    MFT_OUTPUT_DATA_BUFFER db;
    memset(&db, 0, sizeof db);
    if (!e->provides_samples) {
        IMFMediaBuffer_SetCurrentLength(e->out_buf, 0);
        db.pSample = e->out_sample;
    }
    DWORD status = 0;
    HRESULT hr = IMFTransform_ProcessOutput(e->mft, 0, 1, &db, &status);
    RD_RELEASE(db.pEvents);
    if (hr == MF_E_TRANSFORM_STREAM_CHANGE) {
        /* Comum no Quick Sync: na 1ª saída ele "atualiza" o tipo de saída (com
         * SPS/PPS). Aceitamos o tipo novo que ele oferece e pedimos de novo. */
        IMFMediaType *t = NULL;
        bool ok = rd_mf_ok(IMFTransform_GetOutputAvailableType(e->mft, 0, 0, &t),
                           "encoder GetOutputAvailableType") &&
                  rd_mf_ok(IMFTransform_SetOutputType(e->mft, 0, t, 0), "encoder SetOutputType (change)");
        RD_RELEASE(t);
        if (!ok) {
            return RD_ERR_PLATFORM;
        }
        if (e->events != NULL) {
            /* Assíncrono: a troca consumiu o evento HaveOutput; o dado vem
             * num PRÓXIMO evento. RD_ERR_BUSY = "espere outro HaveOutput". */
            return RD_ERR_BUSY;
        }
        memset(&db, 0, sizeof db);
        if (!e->provides_samples) {
            db.pSample = e->out_sample;
        }
        hr = IMFTransform_ProcessOutput(e->mft, 0, 1, &db, &status);
        RD_RELEASE(db.pEvents);
    }
    if (hr == MF_E_TRANSFORM_NEED_MORE_INPUT) {
        return RD_OK;   /* nada ainda */
    }
    if (!rd_mf_ok(hr, "encoder ProcessOutput") || db.pSample == NULL) {
        if (e->provides_samples) {
            RD_RELEASE(db.pSample);
        }
        return RD_ERR_PLATFORM;
    }

    rd_err err = RD_ERR_PLATFORM;
    IMFMediaBuffer *buf = NULL;
    if (SUCCEEDED(IMFSample_ConvertToContiguousBuffer(db.pSample, &buf))) {
        BYTE *src = NULL;
        DWORD len = 0;
        if (SUCCEEDED(IMFMediaBuffer_Lock(buf, &src, NULL, &len))) {
            if (len <= cap) {
                memcpy(out, src, len);
                *out_len = len;
                err = RD_OK;
            } else {
                err = RD_ERR_FULL;
            }
            IMFMediaBuffer_Unlock(buf);
        }
        RD_RELEASE(buf);
    }
    UINT32 clean = 0;
    *is_key = SUCCEEDED(IMFSample_GetUINT32(db.pSample, &MFSampleExtension_CleanPoint, &clean)) && clean;
    if (e->provides_samples) {
        RD_RELEASE(db.pSample);   /* a amostra veio do MFT: a referência é nossa */
    }
    return err;
}

rd_err rd_h264_enc_encode(rd_h264_enc *e, const uint8_t *nv12, bool force_key,
                          uint8_t *out, size_t cap, size_t *out_len, bool *is_key)
{
    if (e == NULL || nv12 == NULL || out == NULL || out_len == NULL || is_key == NULL) {
        return RD_ERR_INVALID_ARG;
    }
    *out_len = 0;
    *is_key = false;
    if (force_key) {
        rd_capi_u4(e->codec, &RD_CAPI_FORCE_KEY, 1);
    }

    /* Rodízio de amostras: um MFT assíncrono pode ainda segurar a amostra do
     * frame anterior; reaproveitá-la já seria uma corrida de dados. */
    IMFSample *sample = e->in[e->in_next];
    rd_err err = rd_fill_buffer(e->in_buf[e->in_next], nv12, rd_nv12_size(e->w, e->h));
    e->in_next = (e->in_next + 1) % RD_IN_POOL;
    if (err != RD_OK) {
        return err;
    }
    IMFSample_SetSampleTime(sample, e->pts);
    IMFSample_SetSampleDuration(sample, e->duration);
    e->pts += e->duration;

    if (e->events == NULL) {   /* --- síncrono (software) --- */
        if (FAILED(IMFTransform_ProcessInput(e->mft, 0, sample, 0))) {
            return RD_ERR_PLATFORM;
        }
        return rd_enc_take_output(e, out, cap, out_len, is_key);
    }

    /* --- assíncrono (hardware): entrada só quando o MFT pedir --- */
    if ((err = rd_enc_wait(e->events, &e->events->need_input)) != RD_OK) {
        rd_log_write(RD_LOG_WARN, "h264", "async encoder: no NeedInput (%s)", rd_err_str(err));
        return err;
    }
    if (!rd_mf_ok(IMFTransform_ProcessInput(e->mft, 0, sample, 0), "async ProcessInput")) {
        return RD_ERR_PLATFORM;
    }
    for (int attempt = 0; attempt < 3; attempt++) {   /* 3: tolera trocas de tipo seguidas */
        if ((err = rd_enc_wait(e->events, &e->events->have_output)) == RD_ERR_TIMEOUT) {
            return RD_OK;   /* saída virá no próximo frame */
        }
        if (err != RD_OK) {
            return err;
        }
        err = rd_enc_take_output(e, out, cap, out_len, is_key);
        if (err != RD_ERR_BUSY) {
            return err;
        }
    }
    return RD_OK;
}

/* ========================================================================= */
/* Decoder                                                                   */
/* ========================================================================= */

struct rd_h264_dec {
    rd_mf_scope scope;
    IMFActivate *act;
    IMFTransform *mft;
    IMFSample *in_sample;
    IMFMediaBuffer *in_buf;
    DWORD in_cap;
    IMFSample *out_sample;
    IMFMediaBuffer *out_buf;
    DWORD out_cap;
    bool provides_samples;
    uint32_t frame_w, frame_h;   /* tamanho codificado (alinhado a 16, ex.: 1088) */
    uint32_t stride;
    LONGLONG pts;
};

/* Escolhe NV12 na saída e lê as dimensões reais do frame decodificado. */
static rd_err rd_dec_set_output(rd_h264_dec *d)
{
    for (DWORD i = 0;; i++) {
        IMFMediaType *t = NULL;
        if (FAILED(IMFTransform_GetOutputAvailableType(d->mft, 0, i, &t))) {
            return RD_ERR_PLATFORM;
        }
        GUID sub;
        bool ok = SUCCEEDED(IMFMediaType_GetGUID(t, &MF_MT_SUBTYPE, &sub)) &&
                  IsEqualGUID(&sub, &MFVideoFormat_NV12) &&
                  SUCCEEDED(IMFTransform_SetOutputType(d->mft, 0, t, 0));
        if (ok) {
            UINT64 size = 0;
            UINT32 stride = 0;
            IMFMediaType_GetUINT64(t, &MF_MT_FRAME_SIZE, &size);
            d->frame_w = (uint32_t)(size >> 32);
            d->frame_h = (uint32_t)size;
            d->stride = SUCCEEDED(IMFMediaType_GetUINT32(t, &MF_MT_DEFAULT_STRIDE, &stride)) &&
                        (INT32)stride > 0 ? stride : d->frame_w;
        }
        RD_RELEASE(t);
        if (ok) {
            break;
        }
    }
    MFT_OUTPUT_STREAM_INFO osi;
    if (FAILED(IMFTransform_GetOutputStreamInfo(d->mft, 0, &osi))) {
        return RD_ERR_PLATFORM;
    }
    d->provides_samples = (osi.dwFlags & (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES |
                                          MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES)) != 0;
    if (!d->provides_samples && osi.cbSize > d->out_cap) {
        RD_RELEASE(d->out_buf);
        RD_RELEASE(d->out_sample);
        d->out_cap = 0;
        if (rd_new_sample(osi.cbSize, &d->out_sample, &d->out_buf) != RD_OK) {
            return RD_ERR_NO_MEMORY;
        }
        d->out_cap = osi.cbSize;
    }
    return RD_OK;
}

rd_err rd_h264_dec_create(rd_h264_dec **out)
{
    if (out == NULL) {
        return RD_ERR_INVALID_ARG;
    }
    *out = NULL;
    rd_h264_dec *d = calloc(1, sizeof *d);
    if (d == NULL) {
        return RD_ERR_NO_MEMORY;
    }
    rd_err err = rd_mf_begin(&d->scope);
    IMFActivate **acts = NULL;
    UINT32 n = 0;
    if (err == RD_OK) {
        MFT_REGISTER_TYPE_INFO in = { MFMediaType_Video, MFVideoFormat_H264 };
        MFT_REGISTER_TYPE_INFO outt = { MFMediaType_Video, MFVideoFormat_NV12 };
        if (FAILED(g_mf.tenum_ex(MFT_CATEGORY_VIDEO_DECODER, MFT_ENUM_FLAG_SYNCMFT | MFT_ENUM_FLAG_SORTANDFILTER,
                             &in, &outt, &acts, &n)) || n == 0 ||
            FAILED(IMFActivate_ActivateObject(acts[0], &IID_IMFTransform, (void **)&d->mft))) {
            err = RD_ERR_PLATFORM;
        } else {
            d->act = acts[0];
            IMFActivate_AddRef(d->act);
        }
        for (UINT32 i = 0; i < n; i++) {
            IMFActivate_Release(acts[i]);
        }
        CoTaskMemFree(acts);
    }
    if (err == RD_OK) {
        /* Baixa latência: sem isto o decoder guarda frames para reordenar (até o
         * tamanho máximo do DPB, ~16-20 frames!), porque o stream não declara
         * que não tem B-frames. Atributo E propriedade: cada versão do Windows
         * respeita um. */
        IMFAttributes *attrs = NULL;
        if (SUCCEEDED(IMFTransform_GetAttributes(d->mft, &attrs))) {
            IMFAttributes_SetUINT32(attrs, &MF_LOW_LATENCY, TRUE);
            RD_RELEASE(attrs);
        }
        ICodecAPI *codec = NULL;
        if (SUCCEEDED(IMFTransform_QueryInterface(d->mft, &IID_ICodecAPI, (void **)&codec))) {
            rd_capi_bool(codec, &RD_CAPI_LOW_LATENCY, true);
            RD_RELEASE(codec);
        }
        IMFMediaType *t = NULL;
        if (FAILED(g_mf.create_media_type(&t))) {
            err = RD_ERR_PLATFORM;
        } else {
            IMFMediaType_SetGUID(t, &MF_MT_MAJOR_TYPE, &MFMediaType_Video);
            IMFMediaType_SetGUID(t, &MF_MT_SUBTYPE, &MFVideoFormat_H264);
            IMFMediaType_SetUINT32(t, &MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
            if (FAILED(IMFTransform_SetInputType(d->mft, 0, t, 0))) {
                err = RD_ERR_PLATFORM;
            }
            RD_RELEASE(t);
        }
    }
    if (err == RD_OK) {
        err = rd_dec_set_output(d);
    }
    if (err == RD_OK &&
        (FAILED(IMFTransform_ProcessMessage(d->mft, MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0)) ||
         FAILED(IMFTransform_ProcessMessage(d->mft, MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0)))) {
        err = RD_ERR_PLATFORM;
    }
    if (err != RD_OK) {
        rd_h264_dec_destroy(&d);
        return err;
    }
    *out = d;
    return RD_OK;
}

void rd_h264_dec_destroy(rd_h264_dec **dec)
{
    if (dec == NULL || *dec == NULL) {
        return;
    }
    rd_h264_dec *d = *dec;
    RD_RELEASE(d->in_buf);
    RD_RELEASE(d->in_sample);
    RD_RELEASE(d->out_buf);
    RD_RELEASE(d->out_sample);
    RD_RELEASE(d->mft);
    if (d->act != NULL) {
        IMFActivate_ShutdownObject(d->act);
        RD_RELEASE(d->act);
    }
    rd_mf_end(&d->scope);
    free(d);
    *dec = NULL;
}

/* Copia o frame decodificado (frame_w x frame_h, com stride) recortando w x h. */
static rd_err rd_dec_copy(rd_h264_dec *d, IMFSample *sample, uint8_t *nv12, uint32_t w, uint32_t h)
{
    if (d->frame_w < w || d->frame_h < h) {
        return RD_ERR_PROTOCOL;   /* o stream não bate com o SCREEN_INFO */
    }
    IMFMediaBuffer *buf = NULL;
    if (FAILED(IMFSample_ConvertToContiguousBuffer(sample, &buf))) {
        return RD_ERR_PLATFORM;
    }
    rd_err err = RD_ERR_PLATFORM;
    BYTE *src = NULL;
    DWORD len = 0;
    if (SUCCEEDED(IMFMediaBuffer_Lock(buf, &src, NULL, &len))) {
        size_t stride = d->stride;
        size_t need = stride * d->frame_h + stride * (d->frame_h / 2);
        if (len >= need) {
            const BYTE *uv_src = src + stride * d->frame_h;   /* plano UV vem após a altura CODIFICADA */
            uint8_t *uv_dst = nv12 + (size_t)w * h;
            for (uint32_t y = 0; y < h; y++) {
                memcpy(nv12 + (size_t)y * w, src + y * stride, w);
            }
            for (uint32_t y = 0; y < h / 2; y++) {
                memcpy(uv_dst + (size_t)y * w, uv_src + y * stride, w);
            }
            err = RD_OK;
        } else {
            err = RD_ERR_PROTOCOL;
        }
        IMFMediaBuffer_Unlock(buf);
    }
    RD_RELEASE(buf);
    return err;
}

rd_err rd_h264_dec_decode(rd_h264_dec *d, const uint8_t *data, size_t len,
                          uint8_t *nv12_out, uint32_t w, uint32_t h, bool *got_frame)
{
    if (d == NULL || data == NULL || len == 0 || len > 0x7FFFFFFFu || nv12_out == NULL ||
        got_frame == NULL || (w | h) & 1u) {
        return RD_ERR_INVALID_ARG;
    }
    *got_frame = false;
    if (len > d->in_cap) {
        /* Cresce só quando chega um frame maior que todos os anteriores. */
        RD_RELEASE(d->in_buf);
        RD_RELEASE(d->in_sample);
        d->in_cap = 0;
        DWORD cap = (DWORD)len + (DWORD)len / 2;
        if (rd_new_sample(cap, &d->in_sample, &d->in_buf) != RD_OK) {
            return RD_ERR_NO_MEMORY;
        }
        d->in_cap = cap;
    }
    rd_err err = rd_fill_buffer(d->in_buf, data, len);
    if (err != RD_OK) {
        return err;
    }
    IMFSample_SetSampleTime(d->in_sample, d->pts);
    d->pts += 333333;
    HRESULT hr = IMFTransform_ProcessInput(d->mft, 0, d->in_sample, 0);
    if (FAILED(hr)) {
        return hr == MF_E_NOTACCEPTING ? RD_ERR_BUSY : RD_ERR_PROTOCOL;
    }

    for (;;) {   /* esvazia a saída: em baixa latência sai no máximo 1 frame */
        MFT_OUTPUT_DATA_BUFFER db;
        memset(&db, 0, sizeof db);
        if (!d->provides_samples) {
            IMFMediaBuffer_SetCurrentLength(d->out_buf, 0);
            db.pSample = d->out_sample;
        }
        DWORD status = 0;
        hr = IMFTransform_ProcessOutput(d->mft, 0, 1, &db, &status);
        RD_RELEASE(db.pEvents);
        if (hr == MF_E_TRANSFORM_NEED_MORE_INPUT) {
            return RD_OK;
        }
        if (hr == MF_E_TRANSFORM_STREAM_CHANGE) {
            /* Primeiro SPS (ou resolução nova): o decoder descobriu o tamanho real. */
            if ((err = rd_dec_set_output(d)) != RD_OK) {
                return err;
            }
            continue;
        }
        if (FAILED(hr) || db.pSample == NULL) {
            return RD_ERR_PROTOCOL;
        }
        err = rd_dec_copy(d, db.pSample, nv12_out, w, h);
        if (d->provides_samples) {
            RD_RELEASE(db.pSample);
        }
        if (err != RD_OK) {
            return err;
        }
        *got_frame = true;
    }
}
