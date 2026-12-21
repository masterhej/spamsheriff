list(APPEND SPAMSHERIFF_CORE_SOURCES
  "${CMAKE_CURRENT_LIST_DIR}/paths.cpp"
  "${CMAKE_CURRENT_LIST_DIR}/sanitize.cpp"
  "${CMAKE_CURRENT_LIST_DIR}/psl.cpp"
  "${CMAKE_CURRENT_LIST_DIR}/vault.cpp"
  "${CMAKE_CURRENT_LIST_DIR}/platform_file.cpp"
)

# Keep the private ScopedDirSyncHooks implementation in vault.cpp visible to
# platform_file.cpp until the vault delegates publication to the file API.
if(UNIX)
  set_source_files_properties(
    "${CMAKE_CURRENT_LIST_DIR}/vault.cpp" "${CMAKE_CURRENT_LIST_DIR}/platform_file.cpp"
    PROPERTIES UNITY_GROUP vault_sync)
endif()
