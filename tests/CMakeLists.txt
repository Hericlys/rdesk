add_executable(rd_core_tests
    test_main.c
    test_bytes.c
    test_arena.c
    test_ring.c
    test_misc.c
    test_proto.c
    test_tiles.c
)
target_link_libraries(rd_core_tests PRIVATE rd_core rd_platform)
if(WIN32)
    target_sources(rd_core_tests PRIVATE test_session.c)
    target_link_libraries(rd_core_tests PRIVATE rd_session)
endif()
rd_target_defaults(rd_core_tests)

# Uma entrada no CTest por suite: uma falha aponta direto o módulo quebrado.
foreach(suite bytes arena ring misc proto tiles)
    add_test(NAME core.${suite} COMMAND rd_core_tests ${suite})
endforeach()

if(WIN32)
    # Integração real (captura de tela + rede local): precisa de sessão interativa.
    add_test(NAME integration.session COMMAND rd_core_tests session)
    set_tests_properties(integration.session PROPERTIES LABELS integration TIMEOUT 60)
endif()
