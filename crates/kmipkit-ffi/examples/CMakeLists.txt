# The C examples of KMIPKit, for any system CMake knows (on Linux and macOS
# the Makefile does the same). The library is built first, from the root of
# the repository:
#
#     cargo build -p kmipkit-ffi
#     cmake -S crates/kmipkit-ffi/examples -B build/examples
#     cmake --build build/examples
#
# KMIPKIT_LIB_DIR says where the library was left (default: target/debug),
# KMIPKIT_INCLUDE_DIR where the header is.

cmake_minimum_required(VERSION 3.21)
project(kmipkit_examples C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

get_filename_component(REPOSITORY "${CMAKE_CURRENT_SOURCE_DIR}/../../.." ABSOLUTE)
set(KMIPKIT_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../include" CACHE PATH "Where kmipkit.h is")
set(KMIPKIT_LIB_DIR "${REPOSITORY}/target/debug" CACHE PATH "Where the library was built")

# The shared library: on Windows a program links the import library of the
# DLL and finds the DLL next to itself when it runs.
if(WIN32)
    set(KMIPKIT_LIBRARY "${KMIPKIT_LIB_DIR}/kmipkit_c.dll.lib")
else()
    find_library(KMIPKIT_LIBRARY kmipkit_c PATHS "${KMIPKIT_LIB_DIR}" NO_DEFAULT_PATH REQUIRED)
    set(CMAKE_BUILD_RPATH "${KMIPKIT_LIB_DIR}")
endif()
find_package(Threads REQUIRED)

set(EXAMPLES quickstart connect key_lifecycle encrypt sign jwt signing_key byok tape config_secret post_quantum wrap_export certificate pool async_pool
    batch reencrypt envelope profiles diagnostics request_hook telemetry listener probe kmipkit_probe transfer)
foreach(example ${EXAMPLES})
    add_executable(${example} ${example}.c common.h portable.h config_secret.h)
    target_include_directories(${example} PRIVATE "${KMIPKIT_INCLUDE_DIR}")
    target_link_libraries(${example} PRIVATE "${KMIPKIT_LIBRARY}" Threads::Threads)
    if(MSVC)
        target_compile_options(${example} PRIVATE /W3)
    else()
        target_compile_options(${example} PRIVATE -Wall -Wextra -Wpedantic -Wsign-conversion -Werror)
    endif()
    if(WIN32)
        add_custom_command(TARGET ${example} POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "${KMIPKIT_LIB_DIR}/kmipkit_c.dll" "$<TARGET_FILE_DIR:${example}>")
    endif()
endforeach()
