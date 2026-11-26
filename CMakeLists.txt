cmake_minimum_required(VERSION 3.21)

project(rdesk
    VERSION 0.1.0
    DESCRIPTION "RDesk - remote desktop in C17"
    LANGUAGES C)

if(WIN32)
    enable_language(RC)   # manifesto (DPI, visual moderno) e informações de versão
endif()

# --- Padrão da linguagem --------------------------------------------------
# C17 explícito e SEM extensões do compilador (-std=c17, não -std=gnu17):
# o código fica portável e o compilador avisa quando dependemos de algo não padrão.
set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)   # compile_commands.json para clangd/IDE

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")
include(RdCompilerOptions)

option(RD_BUILD_TESTS "Compilar os testes unitários" ON)

# --- Camada 1: core (C puro e portável) -----------------------------------
add_library(rd_core STATIC
    src/core/base/err.c
    src/core/base/arena.c
    src/core/base/ring.c
    src/core/base/log.c
    src/core/codec/tiles.c
    src/core/proto/proto.c
)
target_include_directories(rd_core PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/include")
rd_target_defaults(rd_core)

# --- Camada 2: plataforma (único lugar com APIs do SO) --------------------
if(WIN32)
    add_library(rd_platform STATIC
        src/platform/win32/thread_win32.c
        src/platform/win32/net_win32.c
        src/platform/win32/capture_gdi.c
        src/platform/win32/input_win32.c
        src/platform/win32/compress_win32.c
    )
    # _WIN32_WINNT=0x0A00: Windows 10+ (o público-alvo), libera APIs modernas.
    target_compile_definitions(rd_platform PUBLIC WIN32_LEAN_AND_MEAN _WIN32_WINNT=0x0A00 WINVER=0x0A00)
    target_link_libraries(rd_platform PUBLIC ws2_32 cabinet gdi32 user32)
else()
    add_library(rd_platform STATIC src/platform/posix/thread_posix.c)
    find_package(Threads REQUIRED)
    target_link_libraries(rd_platform PUBLIC Threads::Threads)
endif()
target_link_libraries(rd_platform PUBLIC rd_core)
rd_target_defaults(rd_platform)

# --- Camada 3: sessão (host/viewer, portável sobre as interfaces) ---------
# Por enquanto só existe implementação de captura/input/rede para Windows.
if(WIN32)
    add_library(rd_session STATIC
        src/session/msg_io.c
        src/session/host.c
        src/session/viewer.c
    )
    target_link_libraries(rd_session PUBLIC rd_platform)
    rd_target_defaults(rd_session)

    # --- Camada 4: aplicativo Win32 ---------------------------------------
    add_executable(rdesk WIN32 apps/rdesk/main.c apps/rdesk/rdesk.rc)
    target_include_directories(rdesk PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/apps/rdesk")
    # UNICODE: as macros do Windows (IDC_ARROW, CreateWindow...) resolvem para
    # as versões wide (UTF-16), que suportam acentos sem depender da code page.
    target_compile_definitions(rdesk PRIVATE UNICODE _UNICODE)
    target_link_libraries(rdesk PRIVATE rd_session)
    rd_target_defaults(rdesk)
    if(NOT RD_SANITIZE)
        # Linkagem estática: o rdesk.exe roda em outro PC sem DLLs extras
        # (só as do próprio Windows 10/11).
        target_link_options(rdesk PRIVATE -static)
    endif()
endif()

# --- Testes ---------------------------------------------------------------
if(RD_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()
