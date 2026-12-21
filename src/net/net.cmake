list(APPEND SPAMSHERIFF_CORE_SOURCES
  "${CMAKE_CURRENT_LIST_DIR}/platform_socket.cpp"
  "${CMAKE_CURRENT_LIST_DIR}/child_process.cpp"
  "${CMAKE_CURRENT_LIST_DIR}/reactor.cpp"
  "${CMAKE_CURRENT_LIST_DIR}/cidr_trie.cpp"
  "${CMAKE_CURRENT_LIST_DIR}/dns_ares.cpp"
  "${CMAKE_CURRENT_LIST_DIR}/whodis_client.cpp"
)
