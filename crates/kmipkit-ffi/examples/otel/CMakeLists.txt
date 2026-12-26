# The example of kmipkit_otel.h, apart from the others because it needs
# opentelemetry-cpp, with its SDK and its exporters that print, and a compiler
# of C++. The library is built first, from the root of the repository:
#
#     cargo build -p kmipkit-ffi
#     cmake -S crates/kmipkit-ffi/examples/otel -B build/otel
#     cmake --build build/otel

cmake_minimum_required(VERSION 3.21)
project(kmipkit_otel_example C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

get_filename_component(REPOSITORY "${CMAKE_CURRENT_SOURCE_DIR}/../../../.." ABSOLUTE)
set(KMIPKIT_INCLUDE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../include" CACHE PATH "Where kmipkit.h is")
set(KMIPKIT_LIB_DIR "${REPOSITORY}/target/debug" CACHE PATH "Where the library was built")
find_library(KMIPKIT_LIBRARY NAMES kmipkit_c kmipkit_c.dll
    PATHS "${KMIPKIT_LIB_DIR}" NO_DEFAULT_PATH REQUIRED)
find_package(Threads REQUIRED)
find_package(opentelemetry-cpp CONFIG REQUIRED COMPONENTS exporters_ostream)

add_executable(otel otel.c sdk.cpp)
target_include_directories(otel PRIVATE "${KMIPKIT_INCLUDE_DIR}")
target_link_libraries(otel PRIVATE "${KMIPKIT_LIBRARY}" Threads::Threads
    opentelemetry-cpp::api opentelemetry-cpp::sdk
    opentelemetry-cpp::trace opentelemetry-cpp::metrics
    opentelemetry-cpp::ostream_span_exporter opentelemetry-cpp::ostream_metrics_exporter)
if(MSVC)
    target_compile_options(otel PRIVATE /W3)
else()
    target_compile_options(otel PRIVATE -Wall -Wextra -Wpedantic -Werror)
endif()
