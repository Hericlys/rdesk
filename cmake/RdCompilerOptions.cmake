# Opções de compilação compartilhadas por todos os alvos do projeto.
#
#   RD_WARNINGS_AS_ERRORS  transforma avisos em erros (ligue no CI)
#   RD_SANITIZE            lista de sanitizers: "address;undefined" ou "thread"
#                          (TSan não existe no Windows; rode-o no Linux/WSL)

option(RD_WARNINGS_AS_ERRORS "Tratar avisos como erros" OFF)
set(RD_SANITIZE "" CACHE STRING "Sanitizers: address;undefined | thread")

function(rd_target_defaults target)
    if(MSVC)
        # /W4 é o equivalente prático de -Wall -Wextra no MSVC.
        target_compile_options(${target} PRIVATE /W4 /permissive-)
        if(RD_WARNINGS_AS_ERRORS)
            target_compile_options(${target} PRIVATE /WX)
        endif()
    else()
        target_compile_options(${target} PRIVATE
            -Wall -Wextra -Wpedantic        # base pedida nas diretrizes
            -Wshadow                        # variável local escondendo outra
            -Wconversion -Wsign-conversion  # conversões implícitas que perdem dados
            -Wstrict-prototypes             # proíbe "int f()" (sem parâmetros declarados)
            -Wmissing-prototypes            # função não-static sem declaração em header
            -Wvla                           # VLA na stack = estouro imprevisível
            -Wcast-align -Wpointer-arith
            -Wdouble-promotion
            -Wformat=2
        )
        if(RD_WARNINGS_AS_ERRORS)
            target_compile_options(${target} PRIVATE -Werror)
        endif()
    endif()

    if(RD_SANITIZE)
        list(JOIN RD_SANITIZE "," _san)
        # -fno-omit-frame-pointer: stack traces legíveis nos relatórios do sanitizer.
        target_compile_options(${target} PUBLIC -fsanitize=${_san} -fno-omit-frame-pointer -fno-sanitize-recover=all)
        target_link_options(${target} PUBLIC -fsanitize=${_san})
    endif()
endfunction()
