# The option KMIPKIT_CPP_FETCH_C (cmake/KmipkitFetch.cmake) against releases
# made here and served from files: one that is right, one whose SHA256SUMS
# says another sum, and archives with an entry out of their directory.
#   cmake -P tests/fetch_test.cmake          (ctest runs it: test fetch)
# With -DCASE=<release directory> it is one fetch, in a process of its own,
# since a refusal is a FATAL_ERROR.
cmake_minimum_required(VERSION 3.21)
set(CMAKE_SYSTEM_NAME Linux)
# The release of the test is of Linux x86-64, on every system.
set(APPLE FALSE)
set(WIN32 FALSE)
set(CMAKE_SYSTEM_PROCESSOR x86_64)
set(top kmipkit_c-9.9.9-linux-x86_64)

if(DEFINED CASE)
    set(CMAKE_BINARY_DIR "${CASE}/build")
    set(KMIPKIT_RELEASES_URL "file://${CASE}")
    include("${CMAKE_CURRENT_LIST_DIR}/../cmake/KmipkitFetch.cmake")
    if(EXISTS "${CASE}/v9.9.10")
        kmipkit_fetch_c(kmipkit_c c-v 9.9.9 unpacked v9.9.10)
    else()
        kmipkit_fetch_c(kmipkit_c c-v 9.9.9 unpacked)
    endif()
    if(NOT EXISTS "${unpacked}/lib/libkmipkit_c.so")
        message(FATAL_ERROR "not unpacked: ${unpacked}")
    endif()
    message(STATUS "fetched")
    return()
endif()

string(RANDOM LENGTH 8 suffix)
set(work "${CMAKE_CURRENT_BINARY_DIR}/fetch-test-${suffix}")
file(REMOVE_RECURSE "${work}")

# A release in <work>/<case>/c-v9.9.9: the archive of the files under
# <work>/<case>/stage, and SHA256SUMS with its sum or with <sum>.
function(release case sum)
    set(release "${work}/${case}/c-v9.9.9")
    file(MAKE_DIRECTORY "${release}")
    execute_process(COMMAND "${CMAKE_COMMAND}" -E tar czf "${release}/${top}.tar.gz" ${ARGN}
        WORKING_DIRECTORY "${work}/${case}/stage" RESULT_VARIABLE result)
    if(NOT result EQUAL 0)
        message(FATAL_ERROR "cannot make the archive of ${case}")
    endif()
    if(sum STREQUAL "")
        file(SHA256 "${release}/${top}.tar.gz" sum)
    endif()
    file(WRITE "${release}/SHA256SUMS" "${sum}  ${top}.tar.gz\n")
endfunction()

function(expect case outcome)
    execute_process(COMMAND "${CMAKE_COMMAND}" "-DCASE=${work}/${case}" -P "${CMAKE_CURRENT_LIST_FILE}"
        RESULT_VARIABLE result OUTPUT_VARIABLE out ERROR_VARIABLE err)
    # CMake wraps its messages: the words, on one line.
    string(REGEX REPLACE "[ \n]+" " " said "${out}${err}")
    if(NOT said MATCHES "${outcome}")
        message(FATAL_ERROR "${case}: expected \"${outcome}\", got (${result}): ${out}${err}")
    endif()
    message(STATUS "${case}: ${outcome}")
endfunction()

foreach(case good of-all wrong-sum link-out not-under-top)
    file(WRITE "${work}/${case}/stage/${top}/lib/libkmipkit_c.so.1" "ELF")
    file(CREATE_LINK libkmipkit_c.so.1 "${work}/${case}/stage/${top}/lib/libkmipkit_c.so" SYMBOLIC)
endforeach()
release(good "" "${top}")
# The release of KMIPKit 9.9.10, which has the version 9.9.9 of the library.
release(of-all "" "${top}")
file(RENAME "${work}/of-all/c-v9.9.9" "${work}/of-all/v9.9.10")
file(RENAME "${work}/of-all/v9.9.10/SHA256SUMS" "${work}/of-all/v9.9.10/SHA256SUMS-c-9.9.9")
release(wrong-sum "0000000000000000000000000000000000000000000000000000000000000000" "${top}")
file(CREATE_LINK /etc "${work}/link-out/stage/${top}/etc" SYMBOLIC)
release(link-out "" "${top}")
file(WRITE "${work}/not-under-top/stage/elsewhere/evil" "x")
release(not-under-top "" "${top}" elsewhere)

expect(good "fetched")
expect(of-all "fetched")
expect(wrong-sum "HASH mismatch|hash mismatch|Hash mismatch")
expect(link-out "points to /etc, outside its directory: refused")
expect(not-under-top "elsewhere.* is outside the archive's directory: refused")
if(EXISTS "${work}/link-out/build/_kmipkit/${top}" OR EXISTS "${work}/not-under-top/build/_kmipkit/${top}")
    message(FATAL_ERROR "a refused archive was unpacked")
endif()
file(REMOVE_RECURSE "${work}")
