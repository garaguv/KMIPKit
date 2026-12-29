# The tests run against the fake server of the core's tests, with its harness, and see the
# package's own headers: what a newer library says cannot be made with the public ones.
function(add_agility_test name)
    add_executable(${name} ${name}.cpp ${ARGN})
    target_link_libraries(${name} PRIVATE kmipkit::agility_cpp)
    target_include_directories(${name} PRIVATE
        ../../cpp/tests
        ../src
        ${KMIPKIT_AGILITY_C_INCLUDE_DIR}
        ${KMIPKIT_C_INCLUDE_DIR}
    )
    kmipkit_agility_warnings(${name})
endfunction()

add_agility_test(test_agility)
add_agility_test(test_check)
add_agility_test(test_rotation)
add_agility_test(test_migration)
add_agility_test(test_certificates)
add_agility_test(test_common_cases)
add_agility_test(test_connection)
foreach(name test_agility test_check test_rotation test_migration test_certificates test_common_cases test_connection)
    add_test(NAME ${name} COMMAND ${name})
endforeach()

# Only that the headers compile after the macros of windows.h.
add_executable(test_agility_windows_macros test_windows_macros.cpp)
target_link_libraries(test_agility_windows_macros PRIVATE kmipkit::agility_cpp)
kmipkit_agility_warnings(test_agility_windows_macros)
add_test(NAME test_agility_windows_macros COMMAND test_agility_windows_macros)

# The C++ of the guide and of the README, as a source: that it compiles is a test.
set(_pages ../../../docs/cpp/agility.md ../README.md)
list(TRANSFORM _pages PREPEND "${CMAKE_CURRENT_SOURCE_DIR}/" OUTPUT_VARIABLE _page_files)
add_executable(agility_guide_blocks guide_blocks.cpp)
target_compile_features(agility_guide_blocks PRIVATE cxx_std_20)
kmipkit_agility_warnings(agility_guide_blocks)
add_custom_command(
    OUTPUT guide.cpp
    COMMAND agility_guide_blocks "${CMAKE_CURRENT_BINARY_DIR}/guide.cpp" ${_page_files}
    DEPENDS agility_guide_blocks ${_page_files}
)
add_agility_test(test_guide "${CMAKE_CURRENT_BINARY_DIR}/guide.cpp")
add_test(NAME test_guide COMMAND test_guide)

set(_tests test_agility test_check test_rotation test_migration test_certificates test_common_cases test_connection test_agility_windows_macros test_guide)
if(KMIPKIT_AGILITY_CPP_BUILD_EXAMPLES)
    add_agility_test(test_examples)
    add_test(NAME test_examples COMMAND test_examples "$<TARGET_FILE_DIR:agility_example_policy>")
    foreach(example ${KMIPKIT_AGILITY_CPP_EXAMPLES})
        add_dependencies(test_examples agility_example_${example})
    endforeach()
    list(APPEND _tests test_examples)
endif()

set_tests_properties(${_tests} PROPERTIES
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/../../.."
    TIMEOUT 300
)
