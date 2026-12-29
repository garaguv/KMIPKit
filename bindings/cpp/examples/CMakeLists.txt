cmake_minimum_required(VERSION 3.21)

set(KMIPKIT_CPP_EXAMPLES
    quickstart
    connect
    key_lifecycle
    encrypt
    sign
    jwt
    signing_key
    byok
    tape
    config_secret
    transfer
    post_quantum
    wrap_export
    certificate
    pool
    async_pool
    batch
    reencrypt
    envelope
    request_hook
    telemetry
    profiles
    diagnostics
    probe
    listener
)

if(KMIPKIT_CPP_BORINGSSL)
    # BoringSSL calls its package OpenSSL.
    find_package(OpenSSL CONFIG REQUIRED)
    list(APPEND KMIPKIT_CPP_EXAMPLES tls_key)
endif()

if(KMIPKIT_CPP_OPENTELEMETRY)
    find_package(opentelemetry-cpp CONFIG REQUIRED COMPONENTS exporters_ostream)
    list(APPEND KMIPKIT_CPP_EXAMPLES otel)
endif()

foreach(example ${KMIPKIT_CPP_EXAMPLES})
    add_executable(example_${example} ${example}.cpp)
    target_link_libraries(example_${example} PRIVATE kmipkit::cpp)
    if(MSVC)
        target_compile_options(example_${example} PRIVATE /W4 /WX /utf-8)
        # std::getenv is the portable one.
        target_compile_definitions(example_${example} PRIVATE _CRT_SECURE_NO_WARNINGS)
    else()
        target_compile_options(example_${example} PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()
endforeach()

if(KMIPKIT_CPP_OPENTELEMETRY)
    target_link_libraries(example_otel PRIVATE
        opentelemetry-cpp::api opentelemetry-cpp::sdk
        opentelemetry-cpp::trace opentelemetry-cpp::metrics
        opentelemetry-cpp::ostream_span_exporter opentelemetry-cpp::ostream_metrics_exporter)
endif()
if(KMIPKIT_CPP_BORINGSSL)
    target_link_libraries(example_tls_key PRIVATE OpenSSL::SSL OpenSSL::Crypto)
endif()
