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

if(KMIPKIT_CPP_BORINGSSL)
    target_link_libraries(example_tls_key PRIVATE OpenSSL::SSL OpenSSL::Crypto)
endif()
