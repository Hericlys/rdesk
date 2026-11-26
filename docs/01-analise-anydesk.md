# Análise do AnyDesk 9.8.3 (Windows)

> Objetivo: entender **como** um software de acesso remoto desse porte é organizado,
> para projetarmos uma implementação **original**. Nada aqui é código do AnyDesk; o
> projeto não visa compatibilidade de protocolo nem reutiliza nome, ícone ou marca.

## 1. Método e limites

| Fonte | O que deu para observar |
|---|---|
| Análise estática do PE (REA) | formato, seções, entropia, assinatura, recursos |
| Processos em execução (APIs do Windows) | processos, DLLs carregadas, sockets |
| Logs locais do próprio usuário (`ad.trace`, `ad_svc.trace`) | nomes de módulos internos, fluxo de rede, capacidades negociadas |

**Não** foi feita decompilação do código real: o executável é um *stub* com payload
cifrado/comprimido. Desempacotá-lo exigiria contornar a proteção do fabricante (o que
a EULA proíbe), e também não é necessário: o que interessa para o projeto é a
arquitetura, e ela aparece bem pela observação externa.

## 2. O binário

| Item | Valor |
|---|---|
| Arquivo | `C:\Program Files (x86)\AnyDesk\AnyDesk.exe`, 8,55 MB, PE32 (x86, 32 bits) |
| SHA-256 | `979a295b6a68881c9ae7a70c7ba117c26316ecdf9d6afa9dd66b048225df5de9` |
| Build | `release/win_9.8.3` (commit `70d06d2d…`, segundo o log) |
| Assinatura | Authenticode presente, "AnyDesk Software GmbH" (DigiCert G4), com timestamp |
| Mitigações | ASLR (`DYNAMIC_BASE`) e DEP (`NX_COMPAT`) ativos; **CFG desativado**; sem Load Config |

Layout das seções, que mostra o empacotamento:

| Seção | Virtual | No arquivo | Interpretação |
|---|---|---|---|
| `.text` | 10 KB | 10 KB | só o *loader* |
| `.itext` | **31 MB** | **0** | espaço onde o código real é descompactado em runtime |
| `.data` | 8,5 MB | 8,5 MB | payload, entropia **7,9998 bits/byte** (cifrado/comprimido) |
| `.rsrc` | 18 KB | 18 KB | ícones, versão, manifesto |

Também **não há tabela de imports**: as APIs são resolvidas em runtime. Conclusões:

- O produto é um **executável único e autocontido** (sem DLLs próprias; instala e roda portátil).
- Ele é estaticamente linkado: depende só de DLLs do sistema.

**Para o nosso projeto:** um executável único e portátil é uma meta boa. O
empacotamento/ofuscação não vale a pena: ele dispara heurísticas de antivírus e
complica o debug.

## 3. Arquitetura de processos

Encontrei dois processos `AnyDesk.exe` em execução e quatro "papéis" nos logs:

| Papel (log) | Sessão | Função inferida |
|---|---|---|
| `gsvc` | 0 (SYSTEM) | **serviço** do Windows: rede, relay, descoberta, UPnP, firewall, acesso não supervisionado |
| `ctrl` | usuário | **agente** na sessão do usuário: captura de tela, input, clipboard, IPC com o serviço |
| `front` | usuário | **frontend/UI**: janela, visualizador remoto (D3D), áudio de saída |
| `hub` | usuário | coordenação entre instâncias (pouco visto) |

Por que separar assim: no Windows, um serviço roda na *sessão 0* e **não consegue
capturar a tela nem injetar input** na sessão do usuário. Por isso o serviço precisa
lançar um agente dentro da sessão interativa (`wtsapi32` + `CreateProcessAsUser`) e
falar com ele por IPC. Os logs confirmam isso: `app.service - New IPC connection`,
`fiber.ipc_namespace`.

DLLs carregadas no processo de usuário em repouso, agrupadas por função:

- **Rede:** `ws2_32`, `iphlpapi`, `dhcpcsvc`, `winhttp` (detecção de proxy)
- **Criptografia:** `bcryptprimitives`, `crypt32`, `dpapi` (protege segredos locais)
- **Sessões:** `wtsapi32`, `userenv`
- **UI:** `user32`, `gdi32`, `gdiplus`, `comctl32`, `uxtheme`, `windowscodecs`
- **Sistema:** `setupapi`/`cfgmgr32` (dispositivos), `wbem*` (WMI, informações do sistema), `winspool` (impressão remota)

As DLLs de captura e GPU (`d3d11`, `dxgi`) só aparecem durante uma sessão ativa. O log
do visualizador usa `desk_rt.d3d_view`, ou seja, renderização via Direct3D.

## 4. Rede (`anynet`)

Sockets observados:

| Socket | Uso |
|---|---|
| TCP `7070` (LISTEN, IPv4/IPv6) | conexões diretas na LAN |
| UDP `50001` | **descoberta LAN** por multicast |
| TCP → `:443` (ESTABLISHED) | conexão persistente com o **relay** |

Componentes e fluxo, reconstruídos dos logs:

1. **`anynet.relay_connector`**: conecta em `boot.net.anydesk.com` e depois em
   `relay-*.net.anydesk.com`. Antes procura proxy (`connect_proxy`, `socks_proxy`,
   `base.proxy_finder`) e faz *fallback* entre relays ("Switching to boot relays").
2. **Criptografia:** **TLS 1.3, `TLS_AES_256_GCM_SHA384`** (AEAD).
3. **`anynet.main_relay_conn`**: mantém a conexão "main", detecta mudança de rede
   ("Reconnecting due to connectivity change") e aprende o **endereço externo**
   (o servidor informa o IP:porta público do cliente, como num STUN).
4. **`anynet.punch_connector`**: "IPv4 punch socket set up". Faz **NAT hole punching**
   para tentar uma conexão P2P direta. Se não consegue, o tráfego segue pelo relay.
5. **`app.discovery`**: entra num grupo multicast e anuncia o cliente na LAN.
6. **`os_win.upnp_config` / `win_app.firewall_mgr`**: abre porta no roteador (UPnP) e
   cria regra no Firewall do Windows.
7. **`anynet.dns_resolver`**: resolvedor próprio, com timeout.

**Ordem de preferência de conexão:** LAN direta → P2P via punch → relay. É o mesmo
modelo do ICE (WebRTC).

## 5. Modelo de concorrência

- **`fiber.scheduler`**: centenas de linhas como "Spawning child fiber 'relay_connector'
  (parent 'main_relay_conn')". É **concorrência cooperativa estruturada**: cada
  conexão/tarefa é uma *fiber* com pai, e cancelar o pai encerra os filhos
  ("requested quit of fiber").
- **`base.signal.hub`**, **`base.task_queue`**, **`base.prot.job_dispatcher`**:
  barramento de eventos + fila de tarefas + despacho de pacotes.
- **`memory_arena`**: "Reserving arena of N MB". Usa alocadores em arena para evitar
  `malloc` no caminho quente.
- **`impl_selector`**: "using sse2 (intrinsics)". Escolhe a implementação SIMD em
  runtime (conversão de cor, diffs).

## 6. Protocolo de sessão

- **`base.prot.packet_factory`**: pacotes com **tipo + tamanho**, validados na entrada
  (há muitos "Invalid packet received (type=N, N bytes)" no log).
- **Negociação de capacidades.** Cada lado anuncia uma lista (`Remote caps:`). Alguns
  itens: `sound_src/sink`, `keyboard_sink`, `keyboard_unicode`, `relative_mouse_input`,
  `clip_src_files`, `filetransfer_server/client`, `tcp_tunnel`, `remote_printing`,
  `whiteboard`, `privacy_feature`, `block_input`, `send_sas`, `two_factor_auth`,
  `lossless_codec`, `quality_adaptive`, `encoder_reset`, `encoder_retransmit`,
  `multi_stream_session`, `file_continuation`.
- **Features por sessão:** `deskrt, clipboard, chat, audio, input, tcp_tunnel`. São
  **canais multiplexados** sobre a mesma conexão.
- **Vídeo (`desk_rt`):** codec com *reset* e *retransmit* do encoder (recupera perda de
  keyframe), modo **lossless**, qualidade adaptativa, multi-monitor
  ("Remote resolution changed: Monitor N").
- **Áudio:** WASAPI / Core Audio (`audio.core_audio_render`, modo shared) com
  **resampler** e fila de render.
- **Clipboard:** notificações do Windows (`AddClipboardFormatListener`), formatos
  `text` e `files`.
- **Túnel TCP:** port-forward local e reverso (`tcp_tunneling.fwd/bwd`).

## 7. Configuração e licença

- `%APPDATA%\AnyDesk\{user,system,service}.conf` e `%ProgramData%\AnyDesk\…`: arquivos
  `chave=valor` com `.lock` para acesso concorrente, e `regcfg_watcher` para recarregar
  quando mudam.
- **`sif`**: cliente de licença ("License info updated: free-N").
- Logs rotativos (`*.trace`), `connection_trace.txt`, `file_transfer_trace.txt`.

## 8. O que levar para o nosso projeto

| Observado | Decisão para o clone |
|---|---|
| Serviço + agente na sessão + UI | ✅ manter as 3 camadas (é exigência do Windows) |
| Relay + punch + LAN direta | ✅ manter, com **servidor de rendezvous/relay próprio** |
| TLS 1.3 AEAD | ✅ TLS 1.3, com **identidade por chave Ed25519** e *pinning* |
| Fibers cooperativas | ⚠️ em C puro: **event loop por thread** (IOCP/epoll) + máquinas de estado; fibers só se necessário |
| Arenas + SIMD selector | ✅ arenas e ring buffers pré-alocados; SIMD depois |
| Caps negociadas + canais | ✅ bitset de capacidades + canais multiplexados |
| Packer/ofuscação, CFG off | ❌ não copiar; habilitar `/guard:cf`, `/DYNAMICBASE`, `/NXCOMPAT` |

A arquitetura proposta está em [02-arquitetura.md](02-arquitetura.md).
