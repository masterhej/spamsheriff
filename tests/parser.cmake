add_executable(test_parser_adversarial
  "${CMAKE_CURRENT_LIST_DIR}/test_parser_adversarial.cpp"
)
target_link_libraries(test_parser_adversarial
  PRIVATE
    spamkiller_core
    spamkiller_warnings
)
target_compile_definitions(test_parser_adversarial
  PRIVATE
    SPAMKILLER_TEST_FIXTURES_DIR="${CMAKE_CURRENT_LIST_DIR}/fixtures"
)
add_test(NAME test_parser_adversarial COMMAND test_parser_adversarial)
