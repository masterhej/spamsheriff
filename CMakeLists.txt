cmake_minimum_required(VERSION 3.24)
if((CMAKE_HOST_APPLE OR CMAKE_SYSTEM_NAME STREQUAL "Darwin") AND
    NOT DEFINED CMAKE_OSX_DEPLOYMENT_TARGET AND NOT DEFINED ENV{MACOSX_DEPLOYMENT_TARGET})
  set(CMAKE_OSX_DEPLOYMENT_TARGET "14.0" CACHE STRING "Minimum macOS version")
endif()
project(spamsheriff VERSION 0.5.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(SPAMSHERIFF_VERSION "${PROJECT_VERSION}" CACHE STRING "SpamSheriff release version")
set(SPAMSHERIFF_BUNDLE_VERSION "${PROJECT_VERSION}" CACHE STRING "Numeric macOS bundle version")
option(SPAMSHERIFF_DEV_PATHS "Search the source and build trees for data and Whodis" ON)
option(SPAMSHERIFF_PORTABLE_LAYOUT "Install the Whodis engine beside the CLI" OFF)
option(SPAMSHERIFF_FETCH_CARES "Fetch c-ares when no installed package is available" ON)

include(FetchContent)
include(CTest)
option(SPAMSHERIFF_REQUIRE_PINNED_NUSKI "Fetch pinned Nuski unless given an explicit source tree" OFF)
set(NUSKI_DIR "$ENV{NUSKI_DIR}" CACHE PATH "Path to a Nuski source tree")
set(NUSKI_SOURCE_DIR "" CACHE PATH "Alternative path to a Nuski source tree")
set(NUSKI_GIT_TAG "464c14f364ba2ee731b2aba1abafa8856de6d8ae" CACHE STRING "Nuski v0.2.2 revision")
set(NUSKI_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(NUSKI_BUILD_GALLERY OFF CACHE BOOL "" FORCE)
set(NUSKI_INSTALL OFF CACHE BOOL "" FORCE)

set(SPAMSHERIFF_NUSKI_SOURCE_DIR "${NUSKI_DIR}")
if(NOT SPAMSHERIFF_NUSKI_SOURCE_DIR)
  set(SPAMSHERIFF_NUSKI_SOURCE_DIR "${NUSKI_SOURCE_DIR}")
endif()
if(NOT SPAMSHERIFF_NUSKI_SOURCE_DIR AND NOT SPAMSHERIFF_REQUIRE_PINNED_NUSKI AND
    EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../nuski/CMakeLists.txt")
  set(SPAMSHERIFF_NUSKI_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../nuski")
endif()
if(SPAMSHERIFF_NUSKI_SOURCE_DIR)
  add_subdirectory("${SPAMSHERIFF_NUSKI_SOURCE_DIR}" "${CMAKE_BINARY_DIR}/nuski" EXCLUDE_FROM_ALL)
  get_directory_property(_nuski_version DIRECTORY "${SPAMSHERIFF_NUSKI_SOURCE_DIR}" DEFINITION PROJECT_VERSION)
  if(_nuski_version VERSION_LESS 0.2.2)
    message(FATAL_ERROR "SpamSheriff requires Nuski 0.2.2 or newer. Update ${SPAMSHERIFF_NUSKI_SOURCE_DIR}.")
  endif()
else()
  if(NOT SPAMSHERIFF_REQUIRE_PINNED_NUSKI)
    find_package(Nuski 0.2.2 QUIET COMPONENTS core gfx window gpu ui a11y agent desktop pdf)
  endif()
  if(Nuski_FOUND AND BUILD_TESTING)
    # Installed packages may omit the UI test fixture. Fetch just the source
    # tree in that case, without adding a second copy of the library targets.
    get_target_property(_includes Nuski::core INTERFACE_INCLUDE_DIRECTORIES)
    find_path(_nuski_fixtures tests/fixtures/test_sans.ttf
      HINTS "${Nuski_DIR}/../../.." ${_includes} PATH_SUFFIXES .. share/nuski)
    set(SPAMSHERIFF_NUSKI_SOURCE_DIR "${_nuski_fixtures}")
    set(_nuski_subdir SOURCE_SUBDIR tests/fixtures)
  endif()
  if(NOT Nuski_FOUND OR (BUILD_TESTING AND NOT SPAMSHERIFF_NUSKI_SOURCE_DIR))
    FetchContent_Declare(nuski
      GIT_REPOSITORY https://github.com/cyberfracture/nuski.git
      GIT_TAG "${NUSKI_GIT_TAG}" ${_nuski_subdir})
    FetchContent_MakeAvailable(nuski)
    set(SPAMSHERIFF_NUSKI_SOURCE_DIR "${nuski_SOURCE_DIR}")
  endif()
endif()

add_library(spamsheriff_warnings INTERFACE)
if(MSVC)
  target_compile_options(spamsheriff_warnings INTERFACE "$<$<COMPILE_LANGUAGE:CXX>:/W4;/utf-8;/permissive->")
else()
  target_compile_options(spamsheriff_warnings INTERFACE "$<$<COMPILE_LANGUAGE:CXX>:-Wall;-Wextra;-Wpedantic>")
endif()

add_library(spamsheriff_deps INTERFACE)
function(spamsheriff_dependency prefix module)
  foreach(candidate IN LISTS ARGN)
    if(TARGET "${candidate}")
      target_link_libraries(spamsheriff_deps INTERFACE "${candidate}")
      return()
    endif()
  endforeach()
  find_package(PkgConfig REQUIRED)
  pkg_check_modules(${prefix} REQUIRED IMPORTED_TARGET "${module}")
  target_link_libraries(spamsheriff_deps INTERFACE PkgConfig::${prefix})
endfunction()

find_package(SQLite3 QUIET)
if(NOT TARGET SQLite::SQLite3 AND NOT TARGET SQLite3::SQLite3)
  find_package(unofficial-sqlite3 CONFIG QUIET)
endif()
spamsheriff_dependency(SQLITE3 sqlite3 SQLite3::SQLite3 SQLite::SQLite3 unofficial::sqlite3::sqlite3)
find_package(c-ares 1.34 CONFIG QUIET)
if(NOT TARGET c-ares::cares AND NOT TARGET c-ares::cares_static)
  find_package(PkgConfig QUIET)
  if(PkgConfig_FOUND)
    pkg_check_modules(CARES QUIET IMPORTED_TARGET "libcares>=1.34")
  endif()
  if(NOT TARGET PkgConfig::CARES)
    if(NOT SPAMSHERIFF_FETCH_CARES)
      message(FATAL_ERROR "Install c-ares >= 1.34 or enable SPAMSHERIFF_FETCH_CARES")
    endif()
    set(CARES_STATIC ON CACHE BOOL "" FORCE)
    set(CARES_SHARED OFF CACHE BOOL "" FORCE)
    set(CARES_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
    set(CARES_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    set(CARES_INSTALL OFF CACHE BOOL "" FORCE)
    if(APPLE)
      # macOS 27+ SDK declares pipe2() guarded to macOS 27.0, which breaks
      # c-ares's -Werror=partial-availability when targeting macOS 14.0.
      set(HAVE_PIPE2 OFF CACHE BOOL "" FORCE)
    endif()
    FetchContent_Declare(cares
      GIT_REPOSITORY https://github.com/c-ares/c-ares.git
      GIT_TAG v1.34.5
      GIT_SHALLOW TRUE)
    FetchContent_MakeAvailable(cares)
  endif()
endif()
spamsheriff_dependency(CARES libcares c-ares::cares c-ares::cares_static PkgConfig::CARES cares_static cares)
find_package(CURL QUIET)
spamsheriff_dependency(CURL libcurl CURL::libcurl)
find_package(OpenSSL 3 QUIET)
if(OpenSSL_FOUND AND TARGET OpenSSL::SSL AND TARGET OpenSSL::Crypto)
  target_link_libraries(spamsheriff_deps INTERFACE OpenSSL::SSL OpenSSL::Crypto)
else()
  spamsheriff_dependency(OPENSSL "openssl>=3")
endif()
find_package(ZLIB QUIET)
spamsheriff_dependency(ZLIB zlib ZLIB::ZLIB)
find_package(unofficial-libidn2 CONFIG QUIET)
if(TARGET unofficial::libidn2::libidn2)
  target_link_libraries(spamsheriff_deps INTERFACE unofficial::libidn2::libidn2)
else()
  find_path(IDN2_INCLUDE_DIR idn2.h)
  find_library(IDN2_LIBRARY NAMES idn2 libidn2)
  if(IDN2_INCLUDE_DIR AND IDN2_LIBRARY)
    target_include_directories(spamsheriff_deps INTERFACE "${IDN2_INCLUDE_DIR}")
    target_link_libraries(spamsheriff_deps INTERFACE "${IDN2_LIBRARY}")
  else()
    spamsheriff_dependency(IDN2 libidn2)
  endif()
endif()
find_package(Iconv QUIET)
if(Iconv_FOUND AND NOT Iconv_IS_BUILT_IN)
  target_link_libraries(spamsheriff_deps INTERFACE Iconv::Iconv)
elseif(NOT Iconv_FOUND)
  spamsheriff_dependency(ICONV libiconv)
endif()
find_package(Threads REQUIRED)
target_link_libraries(spamsheriff_deps INTERFACE Threads::Threads)
if(WIN32)
  target_link_libraries(spamsheriff_deps INTERFACE ws2_32 advapi32 crypt32 shell32 ole32 psapi)
  target_compile_definitions(spamsheriff_deps INTERFACE NOMINMAX WIN32_LEAN_AND_MEAN _CRT_SECURE_NO_WARNINGS)
endif()

option(SPAMSHERIFF_BUILD_WHODIS_ENGINE "Build the Whodis Go helper when available" ON)
option(SPAMSHERIFF_REQUIRE_PINNED_WHODIS "Fetch pinned Whodis when WHODIS_DIR is unset" OFF)
# Keep relative -D arguments intact until resolving against the source tree below.
set(SPAMSHERIFF_PREBUILT_WHODIS_ENGINE "" CACHE STRING "Prebuilt Whodis engine to use instead of Go")
set(WHODIS_DIR "$ENV{WHODIS_DIR}" CACHE PATH "Optional Whodis source directory")
set(WHODIS_GIT_TAG "41ac4a27ce92e942e77542b1644ea315a92b9861" CACHE STRING "Whodis revision")
set(_engine_name "whodis-gui-engine${CMAKE_EXECUTABLE_SUFFIX}")
set(SPAMSHERIFF_WHODIS_ENGINE_OUTPUT "${CMAKE_BINARY_DIR}/bin/${_engine_name}")
if(SPAMSHERIFF_PREBUILT_WHODIS_ENGINE)
  get_filename_component(SPAMSHERIFF_PREBUILT_WHODIS_ENGINE
    "${SPAMSHERIFF_PREBUILT_WHODIS_ENGINE}" REALPATH BASE_DIR "${CMAKE_CURRENT_SOURCE_DIR}")
  if(NOT EXISTS "${SPAMSHERIFF_PREBUILT_WHODIS_ENGINE}" OR IS_DIRECTORY "${SPAMSHERIFF_PREBUILT_WHODIS_ENGINE}")
    message(FATAL_ERROR "SPAMSHERIFF_PREBUILT_WHODIS_ENGINE must point to an existing executable")
  endif()
  add_custom_target(whodis-gui-engine ALL
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${CMAKE_BINARY_DIR}/bin"
    COMMAND "${CMAKE_COMMAND}" -E copy_if_different
      "${SPAMSHERIFF_PREBUILT_WHODIS_ENGINE}" "${SPAMSHERIFF_WHODIS_ENGINE_OUTPUT}"
    DEPENDS "${SPAMSHERIFF_PREBUILT_WHODIS_ENGINE}"
    VERBATIM)
elseif(SPAMSHERIFF_BUILD_WHODIS_ENGINE)
  find_program(GO_EXECUTABLE go)
  if(GO_EXECUTABLE AND NOT WHODIS_DIR AND SPAMSHERIFF_REQUIRE_PINNED_WHODIS)
    FetchContent_Declare(whodis
      GIT_REPOSITORY https://github.com/masterhej/whodis.git
      GIT_TAG "${WHODIS_GIT_TAG}" SOURCE_SUBDIR v2)
    FetchContent_MakeAvailable(whodis)
    set(WHODIS_DIR "${whodis_SOURCE_DIR}")
  endif()
  if(GO_EXECUTABLE AND WHODIS_DIR)
    set(_go_dir "${WHODIS_DIR}/v2")
    if(NOT IS_DIRECTORY "${_go_dir}/cmd/whodis-gui-engine")
      message(FATAL_ERROR "WHODIS_DIR must contain v2/cmd/whodis-gui-engine")
    endif()
    file(GLOB_RECURSE _go_sources CONFIGURE_DEPENDS "${_go_dir}/*.go")
    string(TOLOWER "${CMAKE_SYSTEM_NAME}" _goos)
    set(_archs "${CMAKE_SYSTEM_PROCESSOR}")
    if(APPLE AND CMAKE_OSX_ARCHITECTURES)
      set(_archs "${CMAKE_OSX_ARCHITECTURES}")
    elseif(WIN32 AND CMAKE_VS_PLATFORM_NAME)
      set(_archs "${CMAKE_VS_PLATFORM_NAME}")
    endif()
    list(LENGTH _archs _arch_count)
    set(_slices "")
    foreach(_arch IN LISTS _archs)
      string(TOLOWER "${_arch}" _goarch)
      if(_goarch MATCHES "^(x86_64|x64|amd64)$")
        set(_goarch amd64)
      elseif(_goarch MATCHES "^(aarch64|arm64)$")
        set(_goarch arm64)
      elseif(_goarch MATCHES "^(i.86|x86|win32)$")
        set(_goarch 386)
      endif()
      set(_output "${SPAMSHERIFF_WHODIS_ENGINE_OUTPUT}")
      if(_arch_count GREATER 1)
        set(_output "${CMAKE_BINARY_DIR}/whodis/${_goarch}/${_engine_name}")
        list(APPEND _slices "${_output}")
      endif()
      get_filename_component(_out_dir "${_output}" DIRECTORY)
      add_custom_command(OUTPUT "${_output}"
        COMMAND "${CMAKE_COMMAND}" -E make_directory "${_out_dir}"
        COMMAND "${CMAKE_COMMAND}" -E env "GOOS=${_goos}" "GOARCH=${_goarch}"
          "${GO_EXECUTABLE}" build -trimpath "-ldflags=-s -w" -o "${_output}" ./cmd/whodis-gui-engine
        WORKING_DIRECTORY "${_go_dir}"
        DEPENDS ${_go_sources} "${_go_dir}/go.mod" "${_go_dir}/go.sum"
        VERBATIM)
    endforeach()
    if(_slices)
      find_program(LIPO_EXECUTABLE lipo REQUIRED)
      add_custom_command(OUTPUT "${SPAMSHERIFF_WHODIS_ENGINE_OUTPUT}"
        COMMAND "${CMAKE_COMMAND}" -E make_directory "${CMAKE_BINARY_DIR}/bin"
        COMMAND "${LIPO_EXECUTABLE}" -create ${_slices} -output "${SPAMSHERIFF_WHODIS_ENGINE_OUTPUT}"
        DEPENDS ${_slices} VERBATIM)
    endif()
    add_custom_target(whodis-gui-engine ALL DEPENDS "${SPAMSHERIFF_WHODIS_ENGINE_OUTPUT}")
  else()
    message(STATUS "Skipping whodis-gui-engine (Whodis sources or Go unavailable)")
  endif()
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
target_compile_definitions(spamsheriff_core PUBLIC SPAMSHERIFF_VERSION="${SPAMSHERIFF_VERSION}")
if(SPAMSHERIFF_DEV_PATHS)
  target_compile_definitions(spamsheriff_core PRIVATE
    SPAMSHERIFF_DEV_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/data"
    SPAMSHERIFF_BUILD_BIN_DIR="${CMAKE_BINARY_DIR}/bin"
  )
endif()
target_link_libraries(spamsheriff_core
  PUBLIC Nuski::core spamsheriff_deps
  PRIVATE spamsheriff_warnings
)

add_executable(spamsheriff WIN32 MACOSX_BUNDLE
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
    Nuski::desktop
    Nuski::a11y
    Nuski::gpu
    Nuski::window
    Nuski::gfx
    Nuski::pdf
    spamsheriff_warnings
)
set_target_properties(spamsheriff PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
)

# Use the same artwork in the desktop shell and platform packages.
set(_app_icon docs/assets/spamsheriff-icon.png)
configure_file("${_app_icon}" bin/data/spamsheriff-icon.png COPYONLY)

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

if(WIN32)
  if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/packaging/resources/spamsheriff.ico")
    target_sources(spamsheriff PRIVATE packaging/resources/spamsheriff.rc)
    target_include_directories(spamsheriff PRIVATE packaging/resources)
  endif()
  if(MINGW)
    target_link_options(spamsheriff PRIVATE -municode)
    target_link_options(spamsheriff-cli PRIVATE -municode)
  endif()
elseif(APPLE)
  set_target_properties(spamsheriff PROPERTIES
    OUTPUT_NAME SpamSheriff
    MACOSX_BUNDLE_BUNDLE_NAME SpamSheriff
    MACOSX_BUNDLE_GUI_IDENTIFIER com.cyberfracture.spamsheriff
    MACOSX_BUNDLE_COPYRIGHT "Copyright © 2026 Aleksandr Oreshkin"
    MACOSX_BUNDLE_SHORT_VERSION_STRING "${SPAMSHERIFF_VERSION}"
    MACOSX_BUNDLE_BUNDLE_VERSION "${SPAMSHERIFF_BUNDLE_VERSION}"
  )
  set(SPAMSHERIFF_MACOS_ICON "" CACHE FILEPATH "Optional SpamSheriff bundle icon (.icns)")
  if(SPAMSHERIFF_MACOS_ICON)
    get_filename_component(_icon "${SPAMSHERIFF_MACOS_ICON}" NAME)
    target_sources(spamsheriff PRIVATE "${SPAMSHERIFF_MACOS_ICON}")
    set_source_files_properties("${SPAMSHERIFF_MACOS_ICON}" PROPERTIES MACOSX_PACKAGE_LOCATION Resources)
    set_target_properties(spamsheriff PROPERTIES MACOSX_BUNDLE_ICON_FILE "${_icon}")
  endif()
  file(GLOB_RECURSE _assets CONFIGURE_DEPENDS RELATIVE "${CMAKE_CURRENT_SOURCE_DIR}" "data/*")
  target_sources(spamsheriff PRIVATE "${_app_icon}")
  set_source_files_properties("${_app_icon}" PROPERTIES MACOSX_PACKAGE_LOCATION "Resources/data")
  foreach(_asset IN LISTS _assets)
    get_filename_component(_folder "${_asset}" DIRECTORY)
    target_sources(spamsheriff PRIVATE "${_asset}")
    set_source_files_properties("${_asset}" PROPERTIES MACOSX_PACKAGE_LOCATION "Resources/${_folder}")
  endforeach()
endif()

install(TARGETS spamsheriff spamsheriff-cli BUNDLE DESTINATION . RUNTIME DESTINATION bin)
install(DIRECTORY data/ DESTINATION share/spamsheriff/data)
install(FILES scripts/spamsheriff_tools.py docs/maintenance.md DESTINATION share/spamsheriff/tools)
install(FILES "${_app_icon}" DESTINATION share/spamsheriff/data)
if(TARGET whodis-gui-engine)
  if(APPLE)
    set(_engine_stage "$<TARGET_BUNDLE_DIR:spamsheriff>/Contents/Helpers")
    install(PROGRAMS "${SPAMSHERIFF_WHODIS_ENGINE_OUTPUT}" DESTINATION "SpamSheriff.app/Contents/Helpers")
  elseif(WIN32 AND CMAKE_CONFIGURATION_TYPES)
    set(_engine_stage "$<TARGET_FILE_DIR:spamsheriff>")
  endif()
  if(_engine_stage)
    # Refresh the helper even when the GUI didn't need to relink.
    add_custom_target(stage-whodis ALL
      COMMAND "${CMAKE_COMMAND}" -E make_directory "${_engine_stage}"
      COMMAND "${CMAKE_COMMAND}" -E copy_if_different "${SPAMSHERIFF_WHODIS_ENGINE_OUTPUT}" "${_engine_stage}/"
      VERBATIM)
    add_dependencies(stage-whodis whodis-gui-engine)
    add_dependencies(spamsheriff stage-whodis)
    add_dependencies(spamsheriff-cli stage-whodis)
  else()
    add_dependencies(spamsheriff whodis-gui-engine)
    add_dependencies(spamsheriff-cli whodis-gui-engine)
  endif()
  if(WIN32 OR SPAMSHERIFF_PORTABLE_LAYOUT)
    install(PROGRAMS "${SPAMSHERIFF_WHODIS_ENGINE_OUTPUT}" DESTINATION bin)
  elseif(NOT APPLE)
    install(PROGRAMS "${SPAMSHERIFF_WHODIS_ENGINE_OUTPUT}" DESTINATION libexec/spamsheriff)
  endif()
endif()

if(UNIX AND NOT APPLE)
  foreach(_name IN ITEMS spamsheriff com.cyberfracture.spamsheriff)
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/packaging/linux/${_name}.desktop")
      install(FILES "packaging/linux/${_name}.desktop" DESTINATION share/applications)
    endif()
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/packaging/linux/${_name}.metainfo.xml")
      install(FILES "packaging/linux/${_name}.metainfo.xml" DESTINATION share/metainfo)
    endif()
  endforeach()
  install(FILES "${_app_icon}" DESTINATION share/icons/hicolor/512x512/apps RENAME spamsheriff.png)
endif()
install(FILES LICENSE packaging/THIRD_PARTY_NOTICES.md DESTINATION share/licenses/spamsheriff)

# Tests
if(BUILD_TESTING)
  configure_file("${_app_icon}" data/spamsheriff-icon.png COPYONLY)
  if(NOT SPAMSHERIFF_DEV_PATHS)
    # Tests run both in the build root and through the binaries in bin/.
    file(GLOB _test_data CONFIGURE_DEPENDS "data/*.json")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${_test_data})
    file(COPY data DESTINATION "${CMAKE_BINARY_DIR}")
    file(COPY data DESTINATION "${CMAKE_BINARY_DIR}/bin")
  endif()
  find_package(Python3 COMPONENTS Interpreter QUIET)
  if(TARGET Python3::Interpreter)
    set(SPAMSHERIFF_PYTHON_EXE "$<TARGET_FILE:Python3::Interpreter>")
  elseif(WIN32)
    set(SPAMSHERIFF_PYTHON_EXE python)
  else()
    set(SPAMSHERIFF_PYTHON_EXE python3)
  endif()
  if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_store.cpp")
    add_executable(test_store tests/test_store.cpp)
    target_link_libraries(test_store PRIVATE spamsheriff_core spamsheriff_warnings)
    add_test(NAME test_store COMMAND test_store)
  endif()
  foreach(_tmod IN ITEMS parser cli net forensics dispatch ui)
    set(_tfrag "${CMAKE_CURRENT_SOURCE_DIR}/tests/${_tmod}.cmake")
    if(EXISTS "${_tfrag}")
      include("${_tfrag}")
    endif()
  endforeach()
endif()
