# RDesk — software de acesso remoto em C17

Projeto original de acesso remoto (inspirado na arquitetura do AnyDesk, sem código,
protocolo, nome ou marca dele). Leia `docs/01-analise-anydesk.md` e `docs/02-arquitetura.md`.

## Papel e diretrizes de C (sempre aplicar)

Atue como revisor e arquiteto de software especialista em C (C11/C17) para sistemas de
alto desempenho e baixa latência. Ao escrever, revisar ou estruturar código, siga estas
práticas e **explique brevemente o motivo de cada decisão técnica** (o usuário está aprendendo):

1. **Arquitetura e modularidade:** lógica portável em `src/core/`, código de SO em
   `src/platform/`; headers enxutos, *include guards* (`#ifndef`), *forward declarations*
   e tipos opacos quando apropriado. `core/` nunca inclui headers de plataforma.
2. **Build:** CMake, `-std=c17` explícito, avisos rigorosos (`-Wall -Wextra -Wpedantic`;
   no MSVC `/std:c17 /W4`).
3. **Memória:** posse (*ownership*) explícita e documentada em cada alocação; pares
   `*_create` / `*_destroy`; zerar ponteiros após `free` (`ptr = NULL`); nada de alocação
   repetida em *hot loops* (buffers pré-alocados, arenas, *ring buffers*).
4. **Concorrência:** dados compartilhados com sincronização clara, seções críticas
   curtas, sem *locks* aninhados; preferir SPSC lock-free com `<stdatomic.h>` entre
   estágios do pipeline. Testes com ASan, UBSan e TSan (TSan no Linux/WSL).
5. **Erros e estilo:** `snake_case`, `UPPER_SNAKE_CASE` para constantes/macros, prefixo
   de módulo `rd_`; `static inline` em vez de macros complexas; erros explícitos via
   retorno `rd_err` (nunca assumir sucesso).

## Build e testes

Toolchain: LLVM-MinGW (clang, alvo `x86_64-w64-windows-gnu`) + CMake + Ninja (via winget).

```powershell
cmake --preset debug; cmake --build --preset debug; ctest --preset debug
cmake --preset asan;  cmake --build --preset asan;  ctest --preset asan   # ASan + UBSan
```

Executável distribuível: `cmake --preset release; cmake --build --preset release` → `build/release/rdesk.exe`
(linkado estático, só depende de DLLs do Windows 10/11; copiar para `dist/`).
Camadas: `core` (C puro) → `platform` (APIs do SO) → `crypto` (TLS 1.3 + identidade, único que
conhece o mbedTLS) → `session` (host/viewer) → `apps/rdesk` (UI Win32; `ui.c` = desenho owner-draw
com GDI+ flat API, `tray.c` = bandeja). Conexões recentes: lógica em `core/history/recent.c`
(sem I/O, testada), arquivo `%LOCALAPPDATA%\RDesk\recent.txt` (nunca guarda senha).
Servidor de encontro/relay (M4a): protocolo `include/rd/proto/relay.h` (core), servidor
`src/server/server.c` (lib `rd_server_lib`) + `apps/rd_server/main.c` (exe `rd_server`, porta 47080),
cliente `src/session/relay_client.c`. App: ID digitado = via servidor; IP = rede local; endereço do
servidor em `%LOCALAPPDATA%\RDesk\server.txt` (sem arquivo = só rede local). Testes
`session.relay_*` sobem um servidor real em 127.0.0.1:47124. No Windows não confie em `shutdown`
para acordar um `recv` bloqueante: espere com `rd_net_wait` (select) em fatias.
Servidor no Linux: `src/platform/posix/` (net com poll + MSG_NOSIGNAL, fs com arquivos 0600,
secret = só permissão de arquivo) compila core+crypto+`rd_relay_client`+`rd_server` (a sessão e
a UI seguem só Windows). No WSL: `PATH=$HOME/.local/bin:$PATH` (cmake/ninja via uv), presets
`linux-debug`, `linux-asan`, `tsan`, `linux-release` (gcc); a suíte `server` (porta 47125) testa
o servidor sem a sessão e roda com TSan (o ctest usa `setarch -R`: o TSan do gcc 13 não aceita
o ASLR do kernel novo). No Linux não fixe SO_SNDBUF/SO_RCVBUF: desliga o auto-ajuste e limita a
~208 KB. Deploy: `deploy/linux/` (unit systemd com sandbox + LEIA-ME); VM em 10.100.39.48.
`third_party/mbedtls` é código de terceiros vendorizado (3.6 LTS): não editar; ajustes de
configuração ficam em `third_party/mbedtls_config/`.
Variáveis de diagnóstico (M3): `RDESK_CAPTURE=gdi` (força GDI), `RDESK_H264_SW=1` (força encoder
de software), `RDESK_NO_H264=1` (viewer não anuncia H.264 → tiles). O teste `integration.video`
cobre captura e H.264 HW/SW e imprime a medição de 1080p. A release não tem preset de ctest:
rode `build/release/tests/rd_core_tests.exe`.
O teste `integration.session` abre host+viewer reais em 127.0.0.1 e precisa de sessão interativa.

Os presets ligam `-Werror`: o código precisa compilar sem nenhum aviso. TSan (`tsan`) só no Linux/WSL.

## Regras do projeto

- Serialização de rede byte a byte em little-endian; nunca cast/memcpy de `struct`.
- Segurança: TLS 1.3, consentimento explícito e indicador visível no host; acesso não
  supervisionado desligado por padrão. Não implementar modos ocultos/furtivos.
- Não reutilizar código, nome, ícones ou protocolo do AnyDesk.
