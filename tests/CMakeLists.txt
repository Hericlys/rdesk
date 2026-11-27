add_executable(rd_core_tests
    test_main.c
    test_bytes.c
    test_arena.c
    test_ring.c
    test_misc.c
    test_proto.c
    test_tiles.c
    test_trust.c
    test_color.c
    test_recent.c
    test_relay.c
    test_crypto.c
    test_server.c
)
target_link_libraries(rd_core_tests PRIVATE rd_core rd_platform rd_relay_client rd_server_lib)
if(WIN32)
    target_sources(rd_core_tests PRIVATE test_session.c test_video.c)
    target_link_libraries(rd_core_tests PRIVATE rd_session)
endif()
rd_target_defaults(rd_core_tests)

# TSan no Linux: o kernel novo usa mais bits de endereço aleatório (ASLR) do
# que o TSan do gcc 13 aceita ("unexpected memory mapping"). setarch -R desliga
# o ASLR só para o processo do teste, sem mexer no sistema nem pedir sudo.
set(RD_TEST_RUNNER "")
if(NOT WIN32 AND "thread" IN_LIST RD_SANITIZE)
    find_program(RD_SETARCH setarch)
    if(RD_SETARCH)
        set(RD_TEST_RUNNER ${RD_SETARCH} -R)
    endif()
endif()

# Uma entrada no CTest por suite: uma falha aponta direto o módulo quebrado.
foreach(suite bytes arena ring misc proto tiles trust color recent relay)
    add_test(NAME core.${suite} COMMAND ${RD_TEST_RUNNER} $<TARGET_FILE:rd_core_tests> ${suite})
endforeach()

# Identidade (DPAPI no Windows, arquivo 0600 no Linux) e TLS 1.3 por 127.0.0.1.
add_test(NAME core.crypto COMMAND ${RD_TEST_RUNNER} $<TARGET_FILE:rd_core_tests> crypto)
set_tests_properties(core.crypto PROPERTIES TIMEOUT 60)
# Servidor de encontro + cliente do relay por 127.0.0.1, sem a sessão:
# roda também no Linux, onde o TSan confere as threads do servidor.
add_test(NAME core.server COMMAND ${RD_TEST_RUNNER} $<TARGET_FILE:rd_core_tests> server)
set_tests_properties(core.server PROPERTIES TIMEOUT 90)

if(WIN32)
    # Captura DXGI/GDI e H.264 (HW e SW): precisa de sessão interativa.
    add_test(NAME integration.video COMMAND ${RD_TEST_RUNNER} $<TARGET_FILE:rd_core_tests> video)
    set_tests_properties(integration.video PROPERTIES LABELS integration TIMEOUT 120)
    # Integração real (captura de tela + rede local): precisa de sessão interativa.
    add_test(NAME integration.session COMMAND ${RD_TEST_RUNNER} $<TARGET_FILE:rd_core_tests> session)
    set_tests_properties(integration.session PROPERTIES LABELS integration TIMEOUT 60)
endif()
