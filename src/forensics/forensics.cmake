list(APPEND SPAMSHERIFF_CORE_SOURCES
  "${CMAKE_CURRENT_LIST_DIR}/received_chain.cpp"
  "${CMAKE_CURRENT_LIST_DIR}/dkim_arc.cpp"
  "${CMAKE_CURRENT_LIST_DIR}/spf_dmarc.cpp"
  "${CMAKE_CURRENT_LIST_DIR}/target_policy.cpp"
)
