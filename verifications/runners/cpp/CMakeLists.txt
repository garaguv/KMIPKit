cmake_minimum_required(VERSION 3.21)
project(kmipkit-verify-cpp VERSION 0.1.0 LANGUAGES C CXX)

option(KMIPKIT_VERIFY_SANITIZE "Build with AddressSanitizer and UndefinedBehaviorSanitizer" OFF)

set(KMIPKIT_CPP_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(KMIPKIT_CPP_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
# It builds the binding too.
add_subdirectory(../../../bindings/cpp-agility kmipkit-agility-cpp)

find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)

# What does not use the library is the code of the C program.
add_executable(kmipkit-verify-cpp
    ../c/catalogue.c
    ../c/claims.c
    ../c/harness.c
    ../c/local.c
    ../c/main.c
    ../c/options.c
    ../c/relay.c
    ../c/report.c
    ../c/settings.c
    ../c/tls.c
    ../c/util.c
    harness.cpp
    kit.cpp
    settings.cpp
    checks_connection.cpp
    checks_messages.cpp
    checks_operations.cpp
    checks_objects.cpp
    checks_algorithms.cpp
    checks_attributes.cpp
    checks_versions.cpp
    checks_agility.cpp
    checks_policies.cpp
    checks_policy_places.cpp
    checks_envelope.cpp
    checks_data.cpp
    checks_signing.cpp
    checks_transfer.cpp
    checks_client.cpp
    checks_vendor.cpp
)

target_compile_definitions(kmipkit-verify-cpp PRIVATE
    VERIFY_LANGUAGE="cpp"
    VERIFY_CASES="${CMAKE_CURRENT_SOURCE_DIR}/../../../tests/common/cases.txt"
    VERIFY_POST_QUANTUM="${CMAKE_CURRENT_SOURCE_DIR}/../../fixtures/post-quantum/"
)
# ../c/verify.h takes its types (kmip_bytes) from kmipkit.h, which the binding keeps private.
target_include_directories(kmipkit-verify-cpp PRIVATE ${KMIPKIT_C_INCLUDE_DIR})
# config_secret.hpp: the function of the guide.
target_include_directories(kmipkit-verify-cpp PRIVATE ../../../bindings/cpp/examples)
set_target_properties(kmipkit-verify-cpp PROPERTIES
    C_STANDARD 11
    C_STANDARD_REQUIRED ON
    C_EXTENSIONS OFF
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
)

target_link_libraries(kmipkit-verify-cpp PRIVATE
    kmipkit::agility_cpp
    OpenSSL::SSL
    OpenSSL::Crypto
    Threads::Threads
    $<$<PLATFORM_ID:Windows>:ws2_32>
)

if(MSVC)
    target_compile_options(kmipkit-verify-cpp PRIVATE /W4 /WX /utf-8)
    # std::getenv is the portable one.
    target_compile_definitions(kmipkit-verify-cpp PRIVATE _CRT_SECURE_NO_WARNINGS)
else()
    target_compile_options(kmipkit-verify-cpp PRIVATE -Wall -Wextra -Wpedantic -Werror)
    if(KMIPKIT_VERIFY_SANITIZE)
        target_compile_options(kmipkit-verify-cpp PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
        target_link_options(kmipkit-verify-cpp PRIVATE -fsanitize=address,undefined)
    endif()
endif()
