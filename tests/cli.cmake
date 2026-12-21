add_executable(mock_whodis_launcher "${CMAKE_CURRENT_LIST_DIR}/mocks/mock_whodis_launcher.cpp")
target_link_libraries(mock_whodis_launcher PRIVATE spamsheriff_warnings)
target_compile_definitions(mock_whodis_launcher PRIVATE
  SPAMSHERIFF_PYTHON_EXE="${SPAMSHERIFF_PYTHON_EXE}"
  SPAMSHERIFF_MOCK_SCRIPT="${CMAKE_CURRENT_LIST_DIR}/mocks/mock_whodis_engine.py"
)
if(MINGW)
  target_link_options(mock_whodis_launcher PRIVATE -municode)
endif()

add_executable(test_cli_e2e
  "${CMAKE_CURRENT_LIST_DIR}/test_cli_e2e.cpp"
  "${CMAKE_CURRENT_LIST_DIR}/mocks/loopback_servers.cpp"
)
target_include_directories(test_cli_e2e PRIVATE
  "${CMAKE_CURRENT_LIST_DIR}"
)
target_link_libraries(test_cli_e2e PRIVATE
  spamsheriff_core
  spamsheriff_warnings
)
target_compile_definitions(test_cli_e2e PRIVATE
  SPAMSHERIFF_PYTHON_EXE="${SPAMSHERIFF_PYTHON_EXE}"
  SPAMSHERIFF_CLI_BIN="$<TARGET_FILE:spamsheriff-cli>"
  SPAMSHERIFF_GUI_BIN="$<TARGET_FILE:spamsheriff>"
  SPAMSHERIFF_MOCK_WHODIS="$<TARGET_FILE:mock_whodis_launcher>"
)
add_dependencies(test_cli_e2e spamsheriff-cli spamsheriff mock_whodis_launcher)
if(TARGET stage-whodis)
  add_dependencies(test_cli_e2e stage-whodis)
endif()
add_test(NAME test_cli_e2e COMMAND test_cli_e2e)

add_executable(bench_500_storm
  "${CMAKE_CURRENT_LIST_DIR}/bench_500_storm.cpp"
)
target_include_directories(bench_500_storm PRIVATE
  "${CMAKE_CURRENT_LIST_DIR}"
)
target_link_libraries(bench_500_storm PRIVATE
  spamsheriff_core
  spamsheriff_warnings
)
target_compile_definitions(bench_500_storm PRIVATE
  SPAMSHERIFF_PYTHON_EXE="${SPAMSHERIFF_PYTHON_EXE}"
  SPAMSHERIFF_MOCK_WHODIS="$<TARGET_FILE:mock_whodis_launcher>"
)
add_dependencies(bench_500_storm mock_whodis_launcher)
add_test(NAME bench_500_storm COMMAND bench_500_storm)
