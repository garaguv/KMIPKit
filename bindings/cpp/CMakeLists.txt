cmake_minimum_required(VERSION 3.21)
project(kmipkit-cpp VERSION 1.3.0 LANGUAGES CXX)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

option(KMIPKIT_CPP_BUILD_TESTS "Build KMIPKit C++ tests" ${PROJECT_IS_TOP_LEVEL})
option(KMIPKIT_CPP_BUILD_EXAMPLES "Build KMIPKit C++ examples" ${PROJECT_IS_TOP_LEVEL})
option(KMIPKIT_CPP_BORINGSSL "Build the TLS example, with the BoringSSL that CMAKE_PREFIX_PATH finds" OFF)
option(KMIPKIT_CPP_OPENTELEMETRY "Build the example and the test of kmipkit/telemetry.hpp; needs opentelemetry-cpp" OFF)
option(KMIPKIT_CPP_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" ON)

set(KMIPKIT_C_INCLUDE_DIR "" CACHE PATH "Path to kmipkit.h (crates/kmipkit-ffi/include)")
set(KMIPKIT_C_LIBRARY "" CACHE FILEPATH "Path to libkmipkit_c (.so/.dylib/.dll.lib)")
# From 1.1.0 on: when kmipkit_c is not found, the archive of its release is
# downloaded, checked against the release's SHA256SUMS (cmake/KmipkitFetch.cmake).
option(KMIPKIT_CPP_FETCH_C "Download the release archive of kmipkit_c when it is not found" OFF)
# The tag of the release it downloads from.
set(KMIPKIT_C_RELEASE_TAG c-v1.3.0)
# The release it downloads: the one this binding was released with (`cargo xtask check` holds it).
set(KMIPKIT_C_RELEASE 1.3.0)

# Locate C ABI headers (in-repo first, then standard paths)
if(NOT KMIPKIT_C_INCLUDE_DIR)
    get_filename_component(_repo_ffi_inc "${CMAKE_CURRENT_SOURCE_DIR}/../../crates/kmipkit-ffi/include" ABSOLUTE)
    if(EXISTS "${_repo_ffi_inc}/kmipkit.h")
        set(KMIPKIT_C_INCLUDE_DIR "${_repo_ffi_inc}" CACHE PATH "Path to kmipkit.h" FORCE)
    else()
        find_path(_found_kmipkit_inc NAMES kmipkit.h)
        if(_found_kmipkit_inc)
            set(KMIPKIT_C_INCLUDE_DIR "${_found_kmipkit_inc}" CACHE PATH "Path to kmipkit.h" FORCE)
        endif()
    endif()
endif()

# Locate kmipkit_c shared/import library
if(NOT KMIPKIT_C_LIBRARY)
    get_filename_component(_repo_target "${CMAKE_CURRENT_SOURCE_DIR}/../../target" ABSOLUTE)
    foreach(_profile debug release)
        if(WIN32)
            set(_cand "${_repo_target}/${_profile}/kmipkit_c.dll.lib")
        elseif(APPLE)
            set(_cand "${_repo_target}/${_profile}/libkmipkit_c.dylib")
        else()
            set(_cand "${_repo_target}/${_profile}/libkmipkit_c.so")
        endif()
        if(EXISTS "${_cand}")
            set(KMIPKIT_C_LIBRARY "${_cand}" CACHE FILEPATH "Path to kmipkit_c library" FORCE)
            break()
        endif()
    endforeach()
endif()
if(NOT KMIPKIT_C_LIBRARY)
    find_library(_found_kmipkit_lib NAMES kmipkit_c kmipkit_c.dll)
    if(_found_kmipkit_lib)
        set(KMIPKIT_C_LIBRARY "${_found_kmipkit_lib}" CACHE FILEPATH "Path to kmipkit_c library" FORCE)
    endif()
endif()
if(NOT KMIPKIT_C_LIBRARY AND KMIPKIT_CPP_FETCH_C)
    include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/KmipkitFetch.cmake")
    kmipkit_fetch_c(kmipkit_c c-v ${KMIPKIT_C_RELEASE} _kmipkit_c_fetched ${KMIPKIT_C_RELEASE_TAG})
    # Its header with it: the one of the library.
    set(KMIPKIT_C_INCLUDE_DIR "${_kmipkit_c_fetched}/include" CACHE PATH "Path to kmipkit.h" FORCE)
    if(WIN32)
        set(_fetched_library "${_kmipkit_c_fetched}/lib/kmipkit_c.dll.lib")
    elseif(APPLE)
        set(_fetched_library "${_kmipkit_c_fetched}/lib/libkmipkit_c.dylib")
    else()
        set(_fetched_library "${_kmipkit_c_fetched}/lib/libkmipkit_c.so")
    endif()
    set(KMIPKIT_C_LIBRARY "${_fetched_library}" CACHE FILEPATH "Path to kmipkit_c library" FORCE)
endif()
if(NOT KMIPKIT_C_INCLUDE_DIR)
    message(FATAL_ERROR "Could not find kmipkit.h; set -DKMIPKIT_C_INCLUDE_DIR=..., or -DKMIPKIT_CPP_FETCH_C=ON")
endif()
if(NOT KMIPKIT_C_LIBRARY)
    message(FATAL_ERROR "Could not find kmipkit_c library; build `cargo build -p kmipkit-ffi`, set -DKMIPKIT_C_LIBRARY=..., or -DKMIPKIT_CPP_FETCH_C=ON to download its release")
endif()

find_package(Threads REQUIRED)

add_library(kmipkit_cpp STATIC
    src/version.cpp
    src/errors.cpp
    src/item.cpp
    src/attributes.cpp
    src/structures.cpp
    src/transfer.cpp
    src/options.cpp
    src/profile.cpp
    src/logs.cpp
    src/request_hook.cpp
    src/batch.cpp
    src/client.cpp
    src/shortcuts.cpp
    src/pool.cpp
    src/async_pool.cpp
    src/server_requests.cpp
    src/probe.cpp
    src/envelope.cpp
    src/jws.cpp
    src/byok.cpp
    src/kmip_key.cpp
    src/generated/attributes.cpp
    src/generated/constants.cpp
    src/generated/operations.cpp
    src/generated/types.cpp
    src/generated/c_names.cpp
)
add_library(kmipkit::cpp ALIAS kmipkit_cpp)

target_compile_features(kmipkit_cpp PUBLIC cxx_std_20)
set_target_properties(kmipkit_cpp PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
    POSITION_INDEPENDENT_CODE ON
)

target_include_directories(kmipkit_cpp
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${KMIPKIT_C_INCLUDE_DIR}
)

target_link_libraries(kmipkit_cpp
    PRIVATE
        # dlsym: the functions added after 1.0.0 are looked up, not linked
        # (src/version.cpp, src/detail/look_up.hpp).
        ${CMAKE_DL_LIBS}
    PUBLIC
        Threads::Threads
        # Where the C library is belongs to this build; once installed, the package config finds it.
        "$<BUILD_INTERFACE:${KMIPKIT_C_LIBRARY}>"
        "$<INSTALL_INTERFACE:kmipkit::c>"
)
if(UNIX)
    get_filename_component(_kmipkit_c_dir "${KMIPKIT_C_LIBRARY}" DIRECTORY)
    target_link_options(kmipkit_cpp INTERFACE "$<BUILD_INTERFACE:-Wl,-rpath,${_kmipkit_c_dir}>")
endif()

if(MSVC)
    # operations.cpp has more sections than an object file takes without it.
    target_compile_options(kmipkit_cpp PRIVATE /W4 /utf-8 /bigobj)
    if(KMIPKIT_CPP_WARNINGS_AS_ERRORS)
        target_compile_options(kmipkit_cpp PRIVATE /WX)
    endif()
else()
    target_compile_options(kmipkit_cpp PRIVATE -Wall -Wextra -Wpedantic)
    if(KMIPKIT_CPP_WARNINGS_AS_ERRORS)
        target_compile_options(kmipkit_cpp PRIVATE -Werror)
    endif()
endif()

set_target_properties(kmipkit_cpp PROPERTIES EXPORT_NAME cpp)

# Install rules
install(TARGETS kmipkit_cpp
    EXPORT kmipkit-cppTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)
install(DIRECTORY include/kmipkit DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

configure_package_config_file(
    cmake/kmipkit-cppConfig.cmake.in
    "${CMAKE_CURRENT_BINARY_DIR}/kmipkit-cppConfig.cmake"
    INSTALL_DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/kmipkit-cpp"
)
write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/kmipkit-cppConfigVersion.cmake"
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
)
install(EXPORT kmipkit-cppTargets
    FILE kmipkit-cppTargets.cmake
    NAMESPACE kmipkit::
    DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/kmipkit-cpp"
)
install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/kmipkit-cppConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/kmipkit-cppConfigVersion.cmake"
    # For the binding of crypto-agility, whose option KMIPKIT_AGILITY_CPP_FETCH_C uses it.
    cmake/KmipkitFetch.cmake
    DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/kmipkit-cpp"
)

# dlsym is in libdl, not in libc, before glibc 2.34.
set(_pc_dl "")
if(CMAKE_DL_LIBS)
    set(_pc_dl " -l${CMAKE_DL_LIBS}")
endif()
file(RELATIVE_PATH _pc_to_prefix
    "${CMAKE_INSTALL_FULL_LIBDIR}/pkgconfig" "${CMAKE_INSTALL_PREFIX}")
configure_file(
    cmake/kmipkit-cpp.pc.in
    "${CMAKE_CURRENT_BINARY_DIR}/kmipkit-cpp.pc"
    @ONLY
)
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/kmipkit-cpp.pc"
    DESTINATION "${CMAKE_INSTALL_LIBDIR}/pkgconfig"
)

if(KMIPKIT_CPP_BUILD_EXAMPLES AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/examples/CMakeLists.txt")
    add_subdirectory(examples)
endif()

if(KMIPKIT_CPP_BUILD_TESTS AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/CMakeLists.txt")
    enable_testing()
    add_subdirectory(tests)
endif()
