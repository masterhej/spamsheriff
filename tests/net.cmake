add_executable(test_net_whodis "${CMAKE_CURRENT_LIST_DIR}/test_net_whodis.cpp")
target_link_libraries(test_net_whodis PRIVATE spamsheriff_core spamsheriff_warnings)
target_compile_definitions(test_net_whodis PRIVATE
  SPAMSHERIFF_PYTHON_EXE="${SPAMSHERIFF_PYTHON_EXE}"
  SPAMSHERIFF_MOCK_WHODIS_ENGINE="$<TARGET_FILE:mock_whodis_launcher>"
)
add_dependencies(test_net_whodis mock_whodis_launcher)
add_test(NAME test_net_whodis COMMAND test_net_whodis)
