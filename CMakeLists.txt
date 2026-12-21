cmake_minimum_required(VERSION 3.24)
project(spamsheriff VERSION 0.1.1 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
option(SPAMSHERIFF_DEV_PATHS "Search the source and build trees for data and Whodis" ON)

# Configurable external source paths with environment variable fallbacks
set(_default_nuski_dir "")
if(DEFINED ENV{NUSKI_DIR} AND NOT "$ENV{NUSKI_DIR}" STREQUAL "")
  set(_default_nuski_dir "$ENV{NUSKI_DIR}")
endif()
set(NUSKI_DIR "${_default_nuski_dir}" CACHE PATH "Path to the Nuski framework source directory")

set(_default_whodis_dir "")
if(DEFINED ENV{WHODIS_DIR} AND NOT "$ENV{WHODIS_DIR}" STREQUAL "")
  set(_default_whodis_dir "$ENV{WHODIS_DIR}")
endif()
set(WHODIS_DIR "${_default_whodis_dir}" CACHE PATH "Optional path to the Whodis v2 source directory")

if(NOT NUSKI_DIR OR NOT EXISTS "${NUSKI_DIR}/CMakeLists.txt")
  message(FATAL_ERROR
    "NUSKI_DIR is not set or does not contain CMakeLists.txt. "
    "Pass -DNUSKI_DIR=<path> or set the NUSKI_DIR environment variable.")
endif()

# Disable Nuski's own tests and gallery before adding subdirectory
set(NUSKI_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(NUSKI_BUILD_GALLERY OFF CACHE BOOL "" FORCE)
add_subdirectory("${NUSKI_DIR}" "${CMAKE_BINARY_DIR}/nuski" EXCLUDE_FROM_ALL)

# Warning flags applied exclusively to SpamSheriff targets
add_library(spamsheriff_warnings INTERFACE)
if(MSVC)
  target_compile_options(spamsheriff_warnings INTERFACE /W4)
else()
  target_compile_options(spamsheriff_warnings INTERFACE -Wall -Wextra -Wpedantic)
endif()

# System dependencies
find_package(PkgConfig REQUIRED)
find_package(Threads REQUIRED)
pkg_check_modules(SQLITE3 REQUIRED IMPORTED_TARGET sqlite3)
pkg_check_modules(CARES REQUIRED IMPORTED_TARGET libcares)
pkg_check_modules(CURL REQUIRED IMPORTED_TARGET libcurl)
pkg_check_modules(OPENSSL REQUIRED IMPORTED_TARGET openssl)
pkg_check_modules(IDN2 REQUIRED IMPORTED_TARGET libidn2)
pkg_check_modules(ZLIB REQUIRED IMPORTED_TARGET zlib)

# Optional Whodis v2 Go engine target
find_program(GO_EXECUTABLE go)
set(SPAMSHERIFF_WHODIS_ENGINE_OUTPUT "${CMAKE_BINARY_DIR}/bin/whodis-gui-engine")
if(WHODIS_DIR AND EXISTS "${WHODIS_DIR}/v2/cmd/whodis-gui-engine" AND GO_EXECUTABLE)
  file(GLOB_RECURSE _whodis_go_sources CONFIGURE_DEPENDS
    "${WHODIS_DIR}/v2/*.go"
    "${WHODIS_DIR}/v2/go.mod"
    "${WHODIS_DIR}/v2/go.sum"
  )
  add_custom_command(
    OUTPUT "${SPAMSHERIFF_WHODIS_ENGINE_OUTPUT}"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${CMAKE_BINARY_DIR}/bin"
    COMMAND "${GO_EXECUTABLE}" build -trimpath -o "${SPAMSHERIFF_WHODIS_ENGINE_OUTPUT}" ./cmd/whodis-gui-engine
    WORKING_DIRECTORY "${WHODIS_DIR}/v2"
    DEPENDS ${_whodis_go_sources}
    COMMENT "Building whodis-gui-engine helper"
    VERBATIM
  )
  add_custom_target(whodis-gui-engine ALL DEPENDS "${SPAMSHERIFF_WHODIS_ENGINE_OUTPUT}")
else()
  message(STATUS "Skipping whodis-gui-engine build (WHODIS_DIR or go not present)")
endif()

# Acyclic module DAG fragments: core -> store -> {parser, net} -> forensics -> dispatch -> cli -> ui
set(SPAMSHERIFF_CORE_SOURCES "")
set(SPAMSHERIFF_UI_SOURCES "")

foreach(_mod IN ITEMS core store parser net forensics dispatch cli)
  set(_frag "${CMAKE_CURRENT_SOURCE_DIR}/src/${_mod}/${_mod}.cmake")
  if(EXISTS "${_frag}")
    include("${_frag}")
  endif()
endforeach()

set(SPAMSHERIFF_HAS_UI FALSE)
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/src/ui/ui.cmake")
  include("${CMAKE_CURRENT_SOURCE_DIR}/src/ui/ui.cmake")
  set(SPAMSHERIFF_HAS_UI TRUE)
endif()

# Core library (zero UI dependencies)
add_library(spamsheriff_core STATIC ${SPAMSHERIFF_CORE_SOURCES})
target_include_directories(spamsheriff_core
  PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}/src"
)
target_compile_definitions(spamsheriff_core PUBLIC SPAMSHERIFF_VERSION="${PROJECT_VERSION}")
if(SPAMSHERIFF_DEV_PATHS)
  target_compile_definitions(spamsheriff_core PRIVATE
    SPAMSHERIFF_DEV_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/data"
    SPAMSHERIFF_BUILD_BIN_DIR="${CMAKE_BINARY_DIR}/bin"
  )
endif()
target_link_libraries(spamsheriff_core
  PUBLIC
    Nuski::core
    PkgConfig::SQLITE3
    PkgConfig::CARES
    PkgConfig::CURL
    PkgConfig::OPENSSL
    PkgConfig::IDN2
    PkgConfig::ZLIB
    Threads::Threads
  PRIVATE
    spamsheriff_warnings
)

# Primary GUI + CLI single binary
add_executable(spamsheriff
  src/main.cpp
  ${SPAMSHERIFF_UI_SOURCES}
)
target_compile_definitions(spamsheriff PRIVATE SPAMSHERIFF_GUI_ENABLED=1)
if(SPAMSHERIFF_HAS_UI)
  target_compile_definitions(spamsheriff PRIVATE SPAMSHERIFF_HAS_UI_SHELL=1)
endif()
target_link_libraries(spamsheriff
  PRIVATE
    spamsheriff_core
    Nuski::ui
    Nuski::a11y
    Nuski::gpu
    Nuski::window
    Nuski::gfx
    spamsheriff_warnings
)
set_target_properties(spamsheriff PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
)

# Pure-core headless CLI companion binary (zero UI dependencies)
add_executable(spamsheriff-cli
  src/main.cpp
)
target_compile_definitions(spamsheriff-cli PRIVATE SPAMSHERIFF_GUI_ENABLED=0)
target_link_libraries(spamsheriff-cli
  PRIVATE
    spamsheriff_core
    spamsheriff_warnings
)
set_target_properties(spamsheriff-cli PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
)

# Keep the installed tree relocatable, matching the executable-relative lookups in core/paths.cpp.
install(TARGETS spamsheriff spamsheriff-cli RUNTIME DESTINATION bin)
if(TARGET whodis-gui-engine)
  install(PROGRAMS "${SPAMSHERIFF_WHODIS_ENGINE_OUTPUT}" DESTINATION bin)
endif()
install(DIRECTORY data/ DESTINATION share/spamsheriff/data)

# Tests
include(CTest)
if(BUILD_TESTING)
  if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_store.cpp")
    add_executable(test_store tests/test_store.cpp)
    target_link_libraries(test_store PRIVATE spamsheriff_core spamsheriff_warnings)
    add_test(NAME test_store COMMAND test_store)
  endif()
  foreach(_tmod IN ITEMS parser net forensics dispatch cli ui)
    set(_tfrag "${CMAKE_CURRENT_SOURCE_DIR}/tests/${_tmod}.cmake")
    if(EXISTS "${_tfrag}")
      include("${_tfrag}")
    endif()
  endforeach()
endif()
