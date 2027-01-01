cmake_minimum_required(VERSION 3.21)

function(add_kmipkit_cpp_test name source)
    add_executable(${name} ${source})
    target_link_libraries(${name} PRIVATE kmipkit::cpp)
    if(MSVC)
        target_compile_options(${name} PRIVATE /W4 /WX /utf-8)
        # std::getenv is the portable one.
        target_compile_definitions(${name} PRIVATE _CRT_SECURE_NO_WARNINGS)
    else()
        target_compile_options(${name} PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()
    add_test(NAME ${name} COMMAND ${name} ${ARGN})
    set_tests_properties(${name} PROPERTIES
        WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/../../.."
        TIMEOUT 300
    )
endfunction()

add_kmipkit_cpp_test(test_client test_client.cpp)
add_kmipkit_cpp_test(test_async_pool test_async_pool.cpp)
add_kmipkit_cpp_test(test_async_changes test_async_changes.cpp)
add_kmipkit_cpp_test(test_shortcuts test_shortcuts.cpp)
add_kmipkit_cpp_test(test_profiles_probe test_profiles_probe.cpp)
add_kmipkit_cpp_test(test_serve_diagnostics test_serve_diagnostics.cpp)
add_kmipkit_cpp_test(test_items_safety test_items_safety.cpp)
add_kmipkit_cpp_test(test_request_hook test_request_hook.cpp)
add_kmipkit_cpp_test(test_fips_state test_fips_state.cpp)
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/fips-by-default.cnf"
    "openssl_conf = init\n[init]\nalg_section = algorithms\n[algorithms]\ndefault_properties = fips=yes\n")
set_tests_properties(test_fips_state PROPERTIES
    ENVIRONMENT "OPENSSL_CONF=${CMAKE_CURRENT_BINARY_DIR}/fips-by-default.cnf")
add_kmipkit_cpp_test(test_hints test_hints.cpp)
add_kmipkit_cpp_test(test_envelope test_envelope.cpp)
# It calls the translation itself, which no public header has.
target_include_directories(test_hints PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/../src" "${KMIPKIT_C_INCLUDE_DIR}")
add_kmipkit_cpp_test(test_windows_macros test_windows_macros.cpp)
add_kmipkit_cpp_test(test_types test_types.cpp)
add_kmipkit_cpp_test(test_operations test_operations.cpp)
add_kmipkit_cpp_test(test_common_cases test_common_cases.cpp)
add_kmipkit_cpp_test(test_common_rest test_common_rest.cpp)
add_kmipkit_cpp_test(test_common_waiting test_common_waiting.cpp)
add_kmipkit_cpp_test(test_common_parts test_common_parts.cpp)
add_kmipkit_cpp_test(test_common_purge test_common_purge.cpp)
add_kmipkit_cpp_test(test_common_rotate test_common_rotate.cpp)
add_kmipkit_cpp_test(test_common_kem test_common_kem.cpp)
add_kmipkit_cpp_test(test_common_shortcuts test_common_shortcuts.cpp)
add_kmipkit_cpp_test(test_common_post_quantum test_common_post_quantum.cpp)
add_kmipkit_cpp_test(test_values test_values.cpp)
add_kmipkit_cpp_test(test_types_header test_types_header.cpp)

# The adapters for OpenTelemetry, of C++ and of C (kmipkit/telemetry.hpp, kmipkit_otel.h), with the
# SDK of opentelemetry-cpp and its exporters in memory.
if(KMIPKIT_CPP_OPENTELEMETRY)
    find_package(opentelemetry-cpp CONFIG REQUIRED COMPONENTS exporters_in_memory)
    add_kmipkit_cpp_test(test_telemetry test_telemetry.cpp)
    target_include_directories(test_telemetry PRIVATE "${KMIPKIT_C_INCLUDE_DIR}")
    target_link_libraries(test_telemetry PRIVATE
        opentelemetry-cpp::api opentelemetry-cpp::sdk
        opentelemetry-cpp::trace opentelemetry-cpp::metrics
        opentelemetry-cpp::in_memory_span_exporter opentelemetry-cpp::in_memory_metric_exporter)
endif()

if(TARGET example_quickstart)
    add_kmipkit_cpp_test(test_examples test_examples.cpp "$<TARGET_FILE:example_quickstart>")
    foreach(example quickstart connect key_lifecycle encrypt batch pool async_pool tape diagnostics profiles probe)
        add_dependencies(test_examples example_${example})
    endforeach()
endif()
if(TARGET example_signing_key)
    add_kmipkit_cpp_test(test_kmip_key test_kmip_key.cpp "$<TARGET_FILE:example_signing_key>")
    add_dependencies(test_kmip_key example_signing_key)
endif()
if(TARGET example_byok)
    add_kmipkit_cpp_test(test_byok test_byok.cpp "$<TARGET_FILE:example_byok>")
    add_dependencies(test_byok example_byok)
endif()
if(TARGET example_config_secret)
    add_kmipkit_cpp_test(test_config_secret test_config_secret.cpp "$<TARGET_FILE:example_config_secret>")
    add_dependencies(test_config_secret example_config_secret)
endif()
if(TARGET example_transfer)
    add_kmipkit_cpp_test(test_transfer test_transfer.cpp "$<TARGET_FILE:example_transfer>")
    add_dependencies(test_transfer example_transfer)
endif()
if(TARGET example_jwt)
    add_kmipkit_cpp_test(test_jws test_jws.cpp "$<TARGET_FILE:example_jwt>")
    add_dependencies(test_jws example_jwt)
endif()
if(TARGET example_post_quantum)
    add_kmipkit_cpp_test(test_post_quantum test_post_quantum.cpp "$<TARGET_FILE:example_post_quantum>")
    add_dependencies(test_post_quantum example_post_quantum)
    # No OpenSSL with ML-DSA and ML-KEM.
    set_tests_properties(test_post_quantum PROPERTIES SKIP_RETURN_CODE 77)
endif()

if(TARGET example_tls_key)
    # The example of C too: this is the only suite of the two that runs on Windows and macOS.
    enable_language(C)
    find_package(OpenSSL CONFIG REQUIRED)
    set(_c_examples "${CMAKE_CURRENT_SOURCE_DIR}/../../../crates/kmipkit-ffi/examples")
    add_executable(c_example_tls_key "${_c_examples}/tls_key.c")
    target_include_directories(c_example_tls_key PRIVATE "${KMIPKIT_C_INCLUDE_DIR}")
    target_link_libraries(c_example_tls_key PRIVATE kmipkit::cpp OpenSSL::SSL OpenSSL::Crypto)
    # BoringSSL is C++ inside.
    set_target_properties(c_example_tls_key PROPERTIES C_STANDARD 11 LINKER_LANGUAGE CXX)
    if(MSVC)
        target_compile_options(c_example_tls_key PRIVATE /W3 /WX /utf-8)
    else()
        target_compile_options(c_example_tls_key PRIVATE -Wall -Wextra -Wpedantic -Wsign-conversion -Werror)
    endif()
    add_kmipkit_cpp_test(test_tls_key test_tls_key.cpp
        "$<TARGET_FILE:example_tls_key>" "$<TARGET_FILE:c_example_tls_key>")
    add_dependencies(test_tls_key example_tls_key c_example_tls_key)
endif()

# The blocks of C++ of the guide compile. The test builds them, so that one that does not is a test
# that fails, not a build that does.
add_executable(guide_blocks guide_blocks.cpp)
target_compile_features(guide_blocks PRIVATE cxx_std_20)
set(_guide "${CMAKE_CURRENT_BINARY_DIR}/guide.cpp")
add_custom_target(guide_source
    COMMAND guide_blocks "${CMAKE_CURRENT_SOURCE_DIR}/../../.." "${_guide}"
    BYPRODUCTS "${_guide}"
    VERBATIM
)
add_library(guide OBJECT EXCLUDE_FROM_ALL "${_guide}")
add_dependencies(guide guide_source)
target_link_libraries(guide PRIVATE kmipkit::cpp)
if(MSVC)
    target_compile_options(guide PRIVATE /utf-8 /bigobj)
endif()
add_test(NAME guide
    COMMAND "${CMAKE_COMMAND}" --build "${CMAKE_BINARY_DIR}" --target guide --config $<CONFIG>
)

# The option KMIPKIT_CPP_FETCH_C, against releases made of files (links need
# no privilege off Windows).
if(NOT WIN32)
    add_test(NAME fetch COMMAND ${CMAKE_COMMAND} -P ${CMAKE_CURRENT_SOURCE_DIR}/fetch_test.cmake)
endif()
