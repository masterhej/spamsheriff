add_executable(test_dispatch_loopback
  "${CMAKE_CURRENT_LIST_DIR}/test_dispatch_loopback.cpp"
  "${CMAKE_CURRENT_LIST_DIR}/mocks/loopback_servers.cpp"
)
target_include_directories(test_dispatch_loopback PRIVATE
  "${CMAKE_CURRENT_LIST_DIR}"
)
target_link_libraries(test_dispatch_loopback PRIVATE
  spamsheriff_core
  spamsheriff_warnings
)
add_test(NAME test_dispatch_loopback COMMAND test_dispatch_loopback)
