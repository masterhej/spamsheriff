add_executable(test_parser_adversarial
  "${CMAKE_CURRENT_LIST_DIR}/test_parser_adversarial.cpp"
)
target_link_libraries(test_parser_adversarial
  PRIVATE
    spamsheriff_core
    spamsheriff_warnings
)
target_compile_definitions(test_parser_adversarial
  PRIVATE
    SPAMSHERIFF_TEST_FIXTURES_DIR="${CMAKE_CURRENT_LIST_DIR}/fixtures"
)
add_test(NAME test_parser_adversarial COMMAND test_parser_adversarial)
