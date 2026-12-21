add_executable(test_forensics_corpus
  "${CMAKE_CURRENT_LIST_DIR}/test_forensics_corpus.cpp"
)
target_link_libraries(test_forensics_corpus
  PRIVATE
    spamsheriff_core
    spamsheriff_warnings
)
target_compile_definitions(test_forensics_corpus
  PRIVATE
    SPAMSHERIFF_TEST_FIXTURES_DIR="${CMAKE_CURRENT_LIST_DIR}/fixtures"
)
add_test(NAME test_forensics_corpus COMMAND test_forensics_corpus)
