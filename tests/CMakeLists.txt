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
)
target_link_libraries(rd_core_tests PRIVATE rd_core rd_platform)
if(WIN32)
    target_sources(rd_core_tests PRIVATE test_session.c test_crypto.c test_video.c)
    target_link_libraries(rd_core_tests PRIVATE rd_session rd_server_lib)
endif()
rd_target_defaults(rd_core_tests)

# Uma entrada no CTest por suite: uma falha aponta direto o módulo quebrado.
foreach(suite bytes arena ring misc proto tiles trust color recent relay)
    add_test(NAME core.${suite} COMMAND rd_core_tests ${suite})
endforeach()

if(WIN32)
    # Identidade (DPAPI, arquivo temporário) e TLS 1.3 por 127.0.0.1.
    add_test(NAME core.crypto COMMAND rd_core_tests crypto)
    set_tests_properties(core.crypto PROPERTIES TIMEOUT 60)
    # Captura DXGI/GDI e H.264 (HW e SW): precisa de sessão interativa.
    add_test(NAME integration.video COMMAND rd_core_tests video)
    set_tests_properties(integration.video PROPERTIES LABELS integration TIMEOUT 120)
    # Integração real (captura de tela + rede local): precisa de sessão interativa.
    add_test(NAME integration.session COMMAND rd_core_tests session)
    set_tests_properties(integration.session PROPERTIES LABELS integration TIMEOUT 60)
endif()
