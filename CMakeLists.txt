cmake_minimum_required(VERSION 3.21)

project(rdesk
    VERSION 0.7.0
    DESCRIPTION "RDesk - remote desktop in C17"
    LANGUAGES C)

if(WIN32)
    enable_language(RC)   # manifesto (DPI, visual moderno) e informaÃ§Ãµes de versÃ£o
endif()

# --- PadrÃ£o da linguagem --------------------------------------------------
# C17 explÃ­cito e SEM extensÃµes do compilador (-std=c17, nÃ£o -std=gnu17):
# o cÃ³digo fica portÃ¡vel e o compilador avisa quando dependemos de algo nÃ£o padrÃ£o.
set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)   # compile_commands.json para clangd/IDE

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")
include(RdCompilerOptions)

option(RD_BUILD_TESTS "Compilar os testes unitÃ¡rios" ON)

# --- Camada 1: core (C puro e portÃ¡vel) -----------------------------------
add_library(rd_core STATIC
    src/core/base/err.c
    src/core/base/arena.c
    src/core/base/ring.c
    src/core/base/log.c
    src/core/codec/tiles.c
    src/core/codec/color.c
    src/core/proto/proto.c
    src/core/proto/relay.c
    src/core/trust/known_hosts.c
    src/core/history/recent.c
)
target_include_directories(rd_core PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
rd_target_defaults(rd_core)

# --- DependÃªncia: mbedTLS 3.6 LTS (TLS 1.3), cÃ³digo em third_party/ ---------
# Compilado como alvo prÃ³prio SEM rd_target_defaults: os avisos rÃ­gidos (e o
# -Werror) valem para o NOSSO cÃ³digo; cÃ³digo de terceiros nÃ£o Ã© nosso para
# corrigir. Os includes entram como SYSTEM pelo mesmo motivo.
file(GLOB RD_MBEDTLS_SOURCES CONFIGURE_DEPENDS
     "${CMAKE_CURRENT_SOURCE_DIR}/third_party/mbedtls/library/*.c")
add_library(rd_mbedtls STATIC ${RD_MBEDTLS_SOURCES})
target_include_directories(rd_mbedtls SYSTEM PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}/third_party/mbedtls/include"
    "${CMAKE_CURRENT_SOURCE_DIR}/third_party/mbedtls_config")
target_include_directories(rd_mbedtls PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/third_party/mbedtls/library")
target_compile_definitions(rd_mbedtls PUBLIC "MBEDTLS_USER_CONFIG_FILE=\"rd_mbedtls_user_config.h\"")
target_compile_options(rd_mbedtls PRIVATE -w)
if(WIN32)
    target_link_libraries(rd_mbedtls PUBLIC bcrypt)   # entropia do SO (BCryptGenRandom)
endif()

# --- Camada 2: plataforma (Ãºnico lugar com APIs do SO) --------------------
if(WIN32)
    add_library(rd_platform STATIC
        src/platform/win32/thread_win32.c
        src/platform/win32/net_win32.c
        src/platform/win32/capture_win32.c
        src/platform/win32/capture_dxgi.c
        src/platform/win32/capture_gdi.c
        src/platform/win32/h264_mf.c
        src/platform/win32/input_win32.c
        src/platform/win32/compress_win32.c
        src/platform/win32/fs_win32.c
        src/platform/win32/secret_win32.c
    )
    # _WIN32_WINNT=0x0A00: Windows 10+ (o pÃºblico-alvo), libera APIs modernas.
    target_compile_definitions(rd_platform PUBLIC WIN32_LEAN_AND_MEAN _WIN32_WINNT=0x0A00 WINVER=0x0A00)
    # d3d11/dxgi: captura DXGI; mfuuid/ole32/oleaut32/strmiids: H.264 (Media Foundation).
    # mfplat.dll NÃO é linkada: é carregada sob demanda (edições "N" do Windows não a têm).
    target_link_libraries(rd_platform PUBLIC ws2_32 cabinet gdi32 user32 crypt32
                          d3d11 dxgi dxguid mfuuid strmiids ole32 oleaut32 uuid)
else()
    # Linux/POSIX: só o necessário para o servidor (rede, threads, arquivos,
    # chave). Captura de tela, input e vídeo continuam só no Windows.
    add_library(rd_platform STATIC
        src/platform/posix/thread_posix.c
        src/platform/posix/net_posix.c
        src/platform/posix/fs_posix.c
        src/platform/posix/secret_posix.c
    )
    find_package(Threads REQUIRED)
    target_link_libraries(rd_platform PUBLIC Threads::Threads)
endif()
target_link_libraries(rd_platform PUBLIC rd_core)
rd_target_defaults(rd_platform)

# --- Camada 2b: criptografia (TLS 1.3 + identidade) -----------------------
# Único lugar que conhece o mbedTLS (PRIVATE): a sessão só vê tipos opacos.
# Compila em todas as plataformas (o servidor no Linux precisa dele).
add_library(rd_crypto STATIC
    src/crypto/crypto.c
    src/crypto/identity.c
    src/crypto/tls.c
    src/crypto/password.c
)
target_link_libraries(rd_crypto PUBLIC rd_platform PRIVATE rd_mbedtls)
rd_target_defaults(rd_crypto)

# --- Cliente do servidor de encontro (viewer e plantão do host) ------------
# Separado da sessão porque só depende de rede + TLS: assim os testes do
# servidor também rodam no Linux (com TSan), onde a sessão não compila.
add_library(rd_relay_client STATIC src/session/relay_client.c)
target_include_directories(rd_relay_client PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src/session")
target_link_libraries(rd_relay_client PUBLIC rd_crypto)
rd_target_defaults(rd_relay_client)

# --- Servidor de encontro + retransmissão (M4) ----------------------------
# Biblioteca (para os testes subirem um servidor real em 127.0.0.1) +
# executável de console. Não depende da sessão nem da UI: só do protocolo
# (core), da rede (platform) e do TLS do canal de controle (crypto).
add_library(rd_server_lib STATIC src/server/server.c)
target_link_libraries(rd_server_lib PUBLIC rd_crypto)
rd_target_defaults(rd_server_lib)
add_executable(rd_server apps/rd_server/main.c)
target_link_libraries(rd_server PRIVATE rd_server_lib)
rd_target_defaults(rd_server)
if(WIN32 AND NOT RD_SANITIZE)
    # Só no Windows: no Linux a glibc estática quebra a resolução de nomes
    # (getaddrinfo carrega módulos dinâmicos). Lá o binário usa só a libc do
    # sistema, que existe em qualquer Ubuntu/Debian.
    target_link_options(rd_server PRIVATE -static)
endif()

# Camadas 3 e 4: captura, input e vídeo só existem para Windows.
if(WIN32)
    # --- Camada 3: sessÃ£o (host/viewer, portÃ¡vel sobre as interfaces) -----
    add_library(rd_session STATIC
        src/session/msg_io.c
        src/session/host.c
        src/session/viewer.c
    )
    target_link_libraries(rd_session PUBLIC rd_relay_client)
    rd_target_defaults(rd_session)

    # --- Camada 4: aplicativo Win32 ---------------------------------------
    add_executable(rdesk WIN32 apps/rdesk/main.c apps/rdesk/tray.c apps/rdesk/ui.c apps/rdesk/rdesk.rc)
    target_include_directories(rdesk PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/apps/rdesk")
    # UNICODE: as macros do Windows (IDC_ARROW, CreateWindow...) resolvem para
    # as versÃµes wide (UTF-16), que suportam acentos sem depender da code page.
    target_compile_definitions(rdesk PRIVATE UNICODE _UNICODE)
    # shell32: bandeja; advapi32: registro (Run); gdiplus: bordas suaves; comctl32: hover dos
    # botões; dwmapi: cor da barra de título; uxtheme: barra de rolagem moderna.
    target_link_libraries(rdesk PRIVATE rd_session shell32 advapi32 gdiplus comctl32 dwmapi uxtheme)
    rd_target_defaults(rdesk)
    if(NOT RD_SANITIZE)
        # Linkagem estÃ¡tica: o rdesk.exe roda em outro PC sem DLLs extras
        # (sÃ³ as do prÃ³prio Windows 10/11).
        target_link_options(rdesk PRIVATE -static)
    endif()
endif()

# --- Testes ---------------------------------------------------------------
if(RD_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()
