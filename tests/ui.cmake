add_executable(test_ui_agent
  "${CMAKE_CURRENT_LIST_DIR}/test_ui_agent.cpp"
  "${CMAKE_CURRENT_LIST_DIR}/mocks/loopback_servers.cpp"
  ${SPAMSHERIFF_UI_SOURCES}
)
target_include_directories(test_ui_agent PRIVATE
  "${CMAKE_CURRENT_LIST_DIR}"
)
target_link_libraries(test_ui_agent PRIVATE
  spamsheriff_core
  Nuski::ui
  Nuski::desktop
  Nuski::a11y
  Nuski::agent
  Nuski::gpu
  Nuski::gfx
  Nuski::pdf
  Nuski::window
  spamsheriff_warnings
)
target_compile_definitions(test_ui_agent PRIVATE
  NUSKI_TEST_FONT="${SPAMSHERIFF_NUSKI_SOURCE_DIR}/tests/fixtures/test_sans.ttf"
)
add_test(NAME test_ui_agent COMMAND test_ui_agent)
