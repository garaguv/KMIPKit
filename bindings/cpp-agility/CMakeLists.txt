cmake_minimum_required(VERSION 3.21)
project(kmipkit-agility-cpp VERSION 1.3.0 LANGUAGES CXX)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

option(KMIPKIT_AGILITY_CPP_BUILD_TESTS "Build the tests of KMIPKit agility for C++" ${PROJECT_IS_TOP_LEVEL})
option(KMIPKIT_AGILITY_CPP_BUILD_EXAMPLES "Build the examples of KMIPKit agility for C++" ${PROJECT_IS_TOP_LEVEL})
option(KMIPKIT_AGILITY_CPP_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" ON)

set(KMIPKIT_C_INCLUDE_DIR "" CACHE PATH "Path to kmipkit.h (crates/kmipkit-ffi/include)")
set(KMIPKIT_AGILITY_C_INCLUDE_DIR "" CACHE PATH "Path to kmipkit_agility.h (crates/kmipkit-agility-ffi/include)")
set(KMIPKIT_AGILITY_C_LIBRARY "" CACHE FILEPATH "Path to libkmipkit_agility_c (.so/.dylib/.dll.lib)")
# From 1.1.0 on: when kmipkit_agility_c is not found, the archive of its release is
# downloaded, checked against the release's SHA256SUMS; kmipkit_c too, through the
# option KMIPKIT_CPP_FETCH_C of the core's binding, which this one turns on.
option(KMIPKIT_AGILITY_CPP_FETCH_C "Download the release archives of kmipkit_agility_c and kmipkit_c when they are not found" OFF)
# The tag of the release it downloads from.
set(KMIPKIT_AGILITY_C_RELEASE_TAG c-agility-v1.2.0)
# The release it downloads: the one this binding was released with (`cargo xtask check` holds it).
set(KMIPKIT_AGILITY_C_RELEASE 1.2.0)
if(KMIPKIT_AGILITY_CPP_FETCH_C)
    set(KMIPKIT_CPP_FETCH_C ON)
endif()

# The binding of the core: the one of the repository first, then the installed one,
# at least of this version, the one next to it (`cargo xtask check` holds it).
set(KMIPKIT_CPP_NEEDED 1.3.0)
if(NOT TARGET kmipkit::cpp)
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../cpp/CMakeLists.txt")
        add_subdirectory(../cpp kmipkit-cpp)
    else()
        find_package(kmipkit-cpp ${KMIPKIT_CPP_NEEDED} CONFIG REQUIRED)
    endif()
endif()

# The C headers, in the repository first, then in the standard paths.
function(find_c_header variable header crate)
    if(NOT ${variable})
        get_filename_component(_in_repository "${CMAKE_CURRENT_SOURCE_DIR}/../../crates/${crate}/include" ABSOLUTE)
        if(EXISTS "${_in_repository}/${header}")
            set(_found "${_in_repository}")
        else()
            find_path(_found NAMES ${header} NO_CACHE)
        endif()
        if(NOT _found)
            message(FATAL_ERROR "Could not find ${header}; set -D${variable}=...")
        endif()
        set(${variable} "${_found}" CACHE PATH "Path to ${header}" FORCE)
    endif()
endfunction()
find_c_header(KMIPKIT_C_INCLUDE_DIR kmipkit.h kmipkit-ffi)

if(NOT KMIPKIT_AGILITY_C_LIBRARY)
    get_filename_component(_target "${CMAKE_CURRENT_SOURCE_DIR}/../../target" ABSOLUTE)
    find_library(_kmipkit_agility_c NAMES kmipkit_agility_c kmipkit_agility_c.dll
        PATHS "${_target}/debug" "${_target}/release" NO_DEFAULT_PATH NO_CACHE)
    if(NOT _kmipkit_agility_c)
        find_library(_kmipkit_agility_c NAMES kmipkit_agility_c kmipkit_agility_c.dll NO_CACHE)
    endif()
    if(_kmipkit_agility_c)
        set(KMIPKIT_AGILITY_C_LIBRARY "${_kmipkit_agility_c}" CACHE FILEPATH "Path to kmipkit_agility_c library" FORCE)
    elseif(KMIPKIT_AGILITY_CPP_FETCH_C)
        if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../cpp/cmake/KmipkitFetch.cmake")
            include("${CMAKE_CURRENT_SOURCE_DIR}/../cpp/cmake/KmipkitFetch.cmake")
        else()
            include("${kmipkit-cpp_DIR}/KmipkitFetch.cmake")
        endif()
        kmipkit_fetch_c(kmipkit_agility_c c-agility-v ${KMIPKIT_AGILITY_C_RELEASE} _fetched ${KMIPKIT_AGILITY_C_RELEASE_TAG})
        set(KMIPKIT_AGILITY_C_INCLUDE_DIR "${_fetched}/include" CACHE PATH "Path to kmipkit_agility.h" FORCE)
        if(WIN32)
            set(_fetched_library "${_fetched}/lib/kmipkit_agility_c.dll.lib")
        elseif(APPLE)
            set(_fetched_library "${_fetched}/lib/libkmipkit_agility_c.dylib")
        else()
            set(_fetched_library "${_fetched}/lib/libkmipkit_agility_c.so")
        endif()
        set(KMIPKIT_AGILITY_C_LIBRARY "${_fetched_library}" CACHE FILEPATH "Path to kmipkit_agility_c library" FORCE)
    else()
        message(FATAL_ERROR "Could not find kmipkit_agility_c; build `cargo build -p kmipkit-agility-ffi`, set -DKMIPKIT_AGILITY_C_LIBRARY=..., or -DKMIPKIT_AGILITY_CPP_FETCH_C=ON to download its release")
    endif()
endif()
find_c_header(KMIPKIT_AGILITY_C_INCLUDE_DIR kmipkit_agility.h kmipkit-agility-ffi)

add_library(kmipkit_agility_cpp STATIC
    src/call.cpp
    src/json.cpp
    src/read.cpp
    src/policy.cpp
    src/steps.cpp
    src/guard.cpp
    src/store.cpp
    src/central.cpp
    src/certificates.cpp
    src/inventory.cpp
)
add_library(kmipkit::agility_cpp ALIAS kmipkit_agility_cpp)

target_compile_features(kmipkit_agility_cpp PUBLIC cxx_std_20)
set_target_properties(kmipkit_agility_cpp PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
    POSITION_INDEPENDENT_CODE ON
    EXPORT_NAME agility_cpp
)
target_include_directories(kmipkit_agility_cpp
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
        ${KMIPKIT_AGILITY_C_INCLUDE_DIR}
        ${KMIPKIT_C_INCLUDE_DIR}
)
target_link_libraries(kmipkit_agility_cpp
    PRIVATE
        # dlsym: kmip_agility_inventory_export is looked up, not linked (src/guard.cpp).
        ${CMAKE_DL_LIBS}
    PUBLIC
        kmipkit::cpp
        # As in the core's: the package config finds the installed one.
        "$<BUILD_INTERFACE:${KMIPKIT_AGILITY_C_LIBRARY}>"
        "$<INSTALL_INTERFACE:kmipkit::agility_c>"
)
if(UNIX)
    get_filename_component(_kmipkit_agility_c_dir "${KMIPKIT_AGILITY_C_LIBRARY}" DIRECTORY)
    target_link_options(kmipkit_agility_cpp INTERFACE
        "$<BUILD_INTERFACE:-Wl,-rpath,${_kmipkit_agility_c_dir}>")
endif()

# The warnings of every target of the package.
function(kmipkit_agility_warnings target)
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4 /utf-8 $<$<BOOL:${KMIPKIT_AGILITY_CPP_WARNINGS_AS_ERRORS}>:/WX>)
        # std::getenv is the portable one.
        target_compile_definitions(${target} PRIVATE _CRT_SECURE_NO_WARNINGS)
    else()
        target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic $<$<BOOL:${KMIPKIT_AGILITY_CPP_WARNINGS_AS_ERRORS}>:-Werror>)
    endif()
endfunction()
kmipkit_agility_warnings(kmipkit_agility_cpp)

# Install rules
set(_config_dir "${CMAKE_INSTALL_LIBDIR}/cmake/kmipkit-agility-cpp")
install(TARGETS kmipkit_agility_cpp
    EXPORT kmipkit-agility-cppTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
)
install(DIRECTORY include/kmipkit DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
configure_package_config_file(
    cmake/kmipkit-agility-cppConfig.cmake.in
    "${CMAKE_CURRENT_BINARY_DIR}/kmipkit-agility-cppConfig.cmake"
    INSTALL_DESTINATION "${_config_dir}"
)
write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/kmipkit-agility-cppConfigVersion.cmake"
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
)
install(EXPORT kmipkit-agility-cppTargets NAMESPACE kmipkit:: DESTINATION "${_config_dir}")
install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/kmipkit-agility-cppConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/kmipkit-agility-cppConfigVersion.cmake"
    DESTINATION "${_config_dir}"
)
# dlsym is in libdl, not in libc, before glibc 2.34.
set(_pc_dl "")
if(CMAKE_DL_LIBS)
    set(_pc_dl " -l${CMAKE_DL_LIBS}")
endif()
file(RELATIVE_PATH _pc_to_prefix
    "${CMAKE_INSTALL_FULL_LIBDIR}/pkgconfig" "${CMAKE_INSTALL_PREFIX}")
configure_file(
    cmake/kmipkit-agility-cpp.pc.in
    "${CMAKE_CURRENT_BINARY_DIR}/kmipkit-agility-cpp.pc"
    @ONLY
)
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/kmipkit-agility-cpp.pc"
    DESTINATION "${CMAKE_INSTALL_LIBDIR}/pkgconfig"
)

# Here, for the tests that run them.
set(KMIPKIT_AGILITY_CPP_EXAMPLES policy policy_rollout policy_signed policy_tag policy_async store policy_from_kmip central policy_targeting policy_deprecate policy_check policy_rotate policy_migrate certificate_expiry kms_cbom)
if(KMIPKIT_AGILITY_CPP_BUILD_EXAMPLES AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/examples/CMakeLists.txt")
    add_subdirectory(examples)
endif()
if(KMIPKIT_AGILITY_CPP_BUILD_TESTS AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/CMakeLists.txt")
    enable_testing()
    add_subdirectory(tests)
endif()
