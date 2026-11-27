# Arquitetura proposta — acesso remoto em C17

> Nome provisório: **RDesk** (prefixo de módulo `rd_`). Troque à vontade, mas evite
> qualquer nome ou ícone parecido com "AnyDesk".
> Base: os achados de [01-analise-anydesk.md](01-analise-anydesk.md) e as diretrizes de C do [CLAUDE.md](../CLAUDE.md).

## 1. Visão geral

```
┌────────────── Máquina controlada (host) ───────────────┐          ┌──────── Máquina que controla (viewer) ───────┐
│ rd_service (SYSTEM, sessão 0)                           │          │ rd_viewer (UI)                               │
│  • rede: LAN / P2P / relay      • acesso não supervisionado│ TLS 1.3 │  • decodifica vídeo  • renderiza (D3D11)     │
│  • lança o agente na sessão do usuário (CreateProcessAsUser)│◄──────►│  • captura teclado/mouse e envia             │
│        ▲ IPC (named pipe)                               │  canais  │                                              │
│ rd_agent (sessão do usuário)                            │ multiplex│                                              │
│  • captura (DXGI Desktop Duplication) • encoder H.264   │          │                                              │
│  • injeta input (SendInput) • clipboard • áudio (WASAPI)│          │                                              │
└─────────────────────────────────────────────────────────┘          └──────────────────────────────────────────────┘
                         ▲                                                       ▲
                         └──────── rd_server (Linux): rendezvous + relay + STUN ──┘
```

Tudo sai de **um único executável**, com modos `--service`, `--agent` e `--viewer` (como
o produto analisado faz). Um binário só simplifica a instalação e a atualização. O
servidor é outro programa.

## 2. Estrutura de diretórios

```
Clone-Anydesk/
├─ CMakeLists.txt
├─ cmake/                    # toolchains, opções de warnings/sanitizers
├─ include/rd/               # headers PÚBLICOS entre módulos (enxutos)
├─ src/
│  ├─ core/                  # C17 portável: sem <windows.h>, sem POSIX
│  │  ├─ base/               # rd_arena, rd_ring (SPSC), rd_log, rd_err, rd_bytes
│  │  ├─ proto/              # framing, serialização explícita, capacidades
│  │  ├─ session/            # máquinas de estado da sessão e dos canais
│  │  ├─ codec/              # interface de encoder/decoder (vtable)
│  │  └─ crypto/             # wrappers de TLS/Ed25519/Argon2 (libs externas)
│  └─ platform/              # tudo que é específico de SO
│     ├─ win32/              # iocp_loop, capture_dxgi, input, service, agent_spawn,
│     │                      # ipc_pipe, clipboard, audio_wasapi, mf_h264
│     └─ posix/              # epoll_loop, sockets (usado pelo servidor e, depois, Linux)
├─ apps/
│  ├─ rdesk/                 # main() do cliente: despacha --service/--agent/--viewer
│  └─ rd_server/             # rendezvous + relay
├─ tests/                    # unitários do core (rodam com ASan/UBSan; TSan no Linux)
└─ docs/
```

**Regra:** `core/` nunca inclui headers de plataforma. A plataforma implementa
interfaces declaradas em `include/rd/platform/*.h`.
*Por quê:* assim o core compila e é testado em qualquer SO, inclusive no CI Linux com
TSan, e portar para Linux/macOS vira só escrever um novo `platform/`.

## 3. Pipeline de vídeo (o caminho quente)

```
[thread captura] --frame--> ring SPSC --> [thread encoder] --pacotes--> ring SPSC --> [thread rede]
   DXGI AcquireNextFrame          (N slots pré-alocados)       H.264 (MF/HW)                 IOCP send
```

- **Uma thread por estágio**, ligadas por *ring buffers* SPSC (um produtor, um
  consumidor) **lock-free** com `<stdatomic.h>`.
  *Por quê:* entre dois estágios fixos não existe disputa de lock e a latência fica
  previsível. Se o ring encher, **descartamos o frame mais antigo**: em acesso remoto,
  um frame atrasado vale menos que um frame novo.
- **Posse explícita:** cada slot do ring pertence ao produtor até o `rd_ring_commit()`
  e ao consumidor até o `rd_ring_release()`. Nenhum `malloc` por frame; os buffers são
  alocados uma vez em `rd_video_pipeline_create()`.
- **Codec:**
  - MVP (M1): diff de tiles + XPRESS (API de compressão do Windows), sem perdas.
  - **M3 (implementado):** H.264 via **Media Foundation**, carregado sob demanda
    (`mfplat.dll`, ausente nas edições "N" do Windows). Tenta o encoder de HARDWARE
    (Quick Sync, NVENC ou AMF, todos via MF, MFT assíncrono com `IMFAsyncCallback`) e
    cai para o encoder de software da Microsoft. Assim o OpenH264 não foi necessário.
  - Conversão BGRX→NV12 (BT.709, faixa completa) em C puro, em ponto fixo (`core/codec/color`).
  - Baixa latência: sem B-frames, `MF_LOW_LATENCY` no encoder E no decoder (sem isso o
    decoder segura ~20 frames), CBR proporcional à área (~0,15 bit/pixel).
  - Só codifica quando a tela muda (diff de tiles), mais 10 frames de "assentamento"
    depois de cada mudança, para o texto ficar nítido.
  - Negociado por capacidade (`RD_CAP_VIDEO_H264`): viewer sem decoder recebe tiles.
- **Captura (M3):** DXGI Desktop Duplication, com GDI como reserva (tela do UAC,
  monitor girado e o 1º frame logo após criar a duplicação, que vem preto se nada
  mudou na tela).
- **Recuperação:** o viewer manda `KEYFRAME_REQ` quando o decoder falha e descarta
  frames até o próximo keyframe.
- **Ainda não feito:** viewer em D3D11 (hoje desenha com `StretchDIBits`, CPU) e o
  pipeline de 3 threads com rings SPSC (hoje captura+codificação rodam numa thread,
  com controle de fluxo por ACK). Ficam para quando a medição mostrar gargalo.

## 4. Rede

**Ordem de tentativa** (o mesmo modelo do ICE):

1. LAN direta (TCP).
2. P2P por *UDP hole punching*, com o endereço público informado pelo servidor.
3. Relay TCP/443.

Detalhes:

- **Descoberta LAN:** anúncio multicast UDP com ID e nome, em intervalo fixo.
- **Event loop:** IOCP no Windows e epoll no servidor Linux, atrás de `rd_loop_*`. Cada
  conexão é uma **máquina de estados** explícita (`enum rd_conn_state`). Não usamos
  callbacks aninhados.
  *Por quê:* em C, máquina de estados é mais fácil de testar e auditar do que fibers.
- **Framing**, com cabeçalho de 8 bytes em *little-endian*:

  | Campo | Tamanho |
  |---|---|
  | `version` | u8 |
  | `channel` | u8 |
  | `type` | u16 |
  | `length` | u32 |

  - Serialização **byte a byte** (`rd_put_u32le`), **nunca** `memcpy`/cast de `struct`.
    *Por quê:* evita depender de padding, endianness e alinhamento do compilador, e
    evita UB por *strict aliasing*.
  - `length` tem limite máximo por canal. Pacote inválido derruba a sessão: o
    protocolo é uma superfície de ataque.
- **Canais:** `CONTROL`, `VIDEO`, `INPUT`, `CLIPBOARD`, `AUDIO`, `FILE`, `TUNNEL`.
- **Capacidades:** um bitset `uint64_t` trocado no handshake. Uma feature só é
  habilitada se os dois lados a anunciam.

### 4.1 Servidor de encontro + retransmissão (M4a, implementado)

Protocolo em `include/rd/proto/relay.h`; servidor em `src/server/` (biblioteca, para os
testes) + `apps/rd_server/` (executável); cliente em `src/session/relay_client.c`.

```
 host (plantão)            rd_server :47080               viewer
   │ CONTROL + TLS ───────────►│  ID = chave do certificado   │
   │◄──── REGISTERED ──────────│                              │
   │                           │◄──────── CONNECT <ID> ───────│
   │◄──── INCOMING <token> ────│                              │
   │ ACCEPT <token> ──────────►│ emenda os dois canos         │
   │◄═════════════ TLS 1.3 de ponta a ponta (sessão normal) ══════════════►│
```

- O servidor **não** participa da sessão: só repassa bytes cifrados.
- O cadastro é autenticado pela chave TLS (ninguém se cadastra com o ID de outro).
- O viewer confere automaticamente que a chave do host corresponde ao ID digitado; um
  servidor malicioso só consegue negar serviço.
- Threads: 1 por conexão + 2 por retransmissão; sockets não bloqueantes com espera
  em fatias (`rd_net_wait`) para o stop sempre acordar. Para milhares de sessões o
  próximo passo é epoll/IOCP atrás da mesma interface.
- Pendente: conferir a chave do servidor (pinning), PROXY protocol atrás de proxy,
  hole punching (M4b).
- Linux: `platform/posix/` (sockets com `poll`, que não tem o limite de 1024 descritores do
  `select`; `MSG_NOSIGNAL` para um cliente caindo não matar o processo com SIGPIPE; arquivos
  0600). A chave do servidor fica protegida só pela permissão do arquivo (como as chaves do
  OpenSSH), e o serviço systemd roda como usuário dinâmico numa sandbox (`deploy/linux/`).

## 5. Segurança (requisito, não extra)

- **TLS 1.3** com mbedTLS 3.6 LTS (vendorizado em `third_party/mbedtls`), sem
  fallback para TLS 1.2, com **autenticação mútua**: host e viewer apresentam um
  certificado autoassinado gerado da própria chave.
- Cada instalação gera um par **ECDSA P-256** (implementado no M2). O rascunho previa
  Ed25519, mas o mbedTLS 3.6 não suporta Ed25519 em certificados/TLS. P-256 dá a mesma
  segurança prática (~128 bits) sem uma segunda biblioteca de cripto. A chave privada
  fica em `%LOCALAPPDATA%\RDesk\identity.bin`, protegida por **DPAPI** (só o mesmo
  usuário do Windows nesta máquina consegue abrir).
- O **ID** é o SHA-256 da chave pública, mostrado como 16 caracteres base32
  (`XXXX-XXXX-XXXX-XXXX`, 80 bits). Internamente compara-se o hash completo.
- **TOFU no viewer:** na primeira conexão o usuário confere o ID com a tela do outro
  PC. Os confirmados ficam em `%LOCALAPPDATA%\RDesk\known_hosts.txt`. Se o mesmo
  endereço aparecer com outra chave, o viewer mostra um alerta (padrão "Não").
- **Consentimento explícito:** o host vê um diálogo para aceitar ou recusar, com o ID
  verificado do viewer, e um **indicador visível** durante toda a sessão. Ordem: TLS
  → o viewer confirma o host → HELLO → diálogo no host → só então vídeo e input.
- **Acesso não supervisionado** (implementado na 0.4) vem **desligado por padrão**.
  A senha nunca é guardada: só PBKDF2-HMAC-SHA256 com sal de 16 bytes e 600k
  iterações (~2 s no i3 de teste), num arquivo cifrado por DPAPI. O Argon2id do
  rascunho exigiria outra biblioteca; o PBKDF2 já vem no mbedTLS. A senha só é
  enviada DEPOIS da confirmação do ID do host (nunca a um impostor), dentro do TLS.
  Bloqueio: 5 erros seguidos → 60 s, dobrando até 15 min, sem calcular hash
  durante o bloqueio. O indicador de sessão aparece sempre, com "entrou COM SENHA".
- **Várias telas** (0.4): o host lista os monitores (`MONITOR_LIST`), o viewer
  escolhe (`MONITOR_SELECT`, menu "Telas"); a captura troca de saída DXGI e o mouse
  usa `MOUSEEVENTF_VIRTUALDESK` (funciona com monitor em coordenada negativa).
- **Log de auditoria local:** quem conectou, quando e quais canais usou.
- **Build:** `/guard:cf`, `/DYNAMICBASE`, `/NXCOMPAT`, `/W4`, sem empacotamento.

O produto analisado tem CFG desligado; nós ligamos.

## 6. Convenções de código (resumo do CLAUDE.md)

```c
/* include/rd/base/ring.h */
#ifndef RD_BASE_RING_H
#define RD_BASE_RING_H

#include <stddef.h>
#include "rd/base/err.h"

typedef struct rd_ring rd_ring;          /* opaco: layout só no .c */

/* Cria um ring de `slots` blocos de `slot_size` bytes. Posse: o chamador
 * é dono do ring retornado em *out e deve liberar com rd_ring_destroy(). */
rd_err rd_ring_create(size_t slots, size_t slot_size, rd_ring **out);
void   rd_ring_destroy(rd_ring **ring);  /* zera *ring (evita use-after-free) */

#endif /* RD_BASE_RING_H */
```

- `rd_err` é um `enum` com `RD_OK = 0`, e toda função falível retorna esse tipo.
  *Por quê:* o erro fica no tipo e não depende de `errno` global.
- Os pares `*_create` / `*_destroy` recebem `T **` para zerar o ponteiro do chamador.
- Para utilidades pequenas, `static inline` em vez de macros.

## 7. Roadmap

| Marco | Entrega | Testa |
|---|---|---|
| **M0** | CMake, `core/base` (arena, ring, log, err, bytes), testes + ASan/UBSan | infraestrutura |
| **M1** | LAN sem criptografia: captura DXGI → tiles+LZ4 → TCP → viewer GDI; mouse/teclado de volta | o pipeline inteiro |
| **M2** | TLS 1.3 + identidade Ed25519 + diálogo de consentimento | segurança básica |
| **M3** | H.264 via Media Foundation (HW, com fallback SW) + captura DXGI + keyframe sob pedido (viewer D3D11 adiado) | latência/banda |
| **M4** | `rd_server`: rendezvous + relay TCP (feito: M4a); hole punching adiado (M4b) | fora da LAN |
| **M5** | Serviço + agente por sessão (UAC/tela de login), clipboard, transferência de arquivos | uso real |
| **M6** | Áudio WASAPI, multi-monitor, túnel TCP, qualidade adaptativa | paridade de features |

## 8. Dependências sugeridas

| Uso | Biblioteca | Licença |
|---|---|---|
| TLS 1.3 | mbedTLS 3.x (fácil de linkar estático) | Apache-2.0 |
| Ed25519, Argon2id | libsodium | ISC |
| Compressão (MVP) | LZ4 | BSD-2 |
| H.264 software | OpenH264 | BSD-2 |
| H.264 hardware | Media Foundation (Windows SDK) | sistema |

Evite x264 e FFmpeg com GPL: eles obrigam o projeto inteiro a ser GPL.
