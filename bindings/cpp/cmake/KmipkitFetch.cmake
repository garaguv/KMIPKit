# kmipkit_fetch_c(<name> <tag prefix> <version> <variable> [<release tag>])
#
# Downloads the release archive of a C library of KMIPKit for this platform
# (`<name>-<version>-<platform>.tar.gz`, `.zip` on Windows) from GitHub over
# HTTPS, checks it against the SHA-256 the release's SHA256SUMS gives, checks
# that every entry stays in its directory, and unpacks it in the build tree.
# <variable> is set to the unpacked directory (include/, lib/, bin/). One
# unpacked before is used as it is. docs/cpp/install.md.
#
# <release tag> is the release that has it: vX.Y.Z, one of KMIPKit, with the
# files of every package and the checksums of each in a file of its own;
# without it, the release of the library alone, <tag prefix><version>.

# Where the releases are; changed only by the tests.
set(KMIPKIT_RELEASES_URL "https://github.com/garaguv/KMIPKit/releases/download"
    CACHE STRING "Where the releases of the C libraries of KMIPKit are")
mark_as_advanced(KMIPKIT_RELEASES_URL)

function(kmipkit_fetch_c name tag version variable)
    set(_extension tar.gz)
    if(WIN32 AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(AMD64|x86_64)$")
        set(_platform windows-x86_64)
        set(_extension zip)
    elseif(APPLE AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(arm64|aarch64)$")
        set(_platform macos-arm64)
    elseif(APPLE AND CMAKE_SYSTEM_PROCESSOR STREQUAL "x86_64")
        set(_platform macos-x86_64)
    elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$")
        set(_platform linux-x86_64)
    elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64)$")
        set(_platform linux-aarch64)
    else()
        message(FATAL_ERROR "No release of ${name} for ${CMAKE_SYSTEM_NAME} on ${CMAKE_SYSTEM_PROCESSOR}: "
            "build it from source (docs/c/building.md)")
    endif()
    set(_top "${name}-${version}-${_platform}")
    set(_archive "${_top}.${_extension}")
    string(REPLACE "." "\\." _top_pattern "${_top}")
    set(_dir "${CMAKE_BINARY_DIR}/_kmipkit/${_top}")
    if(NOT EXISTS "${_dir}")
        set(_tag "${tag}${version}")
        if(ARGC GREATER 4)
            set(_tag "${ARGV4}")
        endif()
        set(_sums SHA256SUMS)
        if(_tag MATCHES "^v[0-9]")
            string(REGEX REPLACE "-v$" "" _package "${tag}")
            set(_sums "SHA256SUMS-${_package}-${version}")
        endif()
        set(_release "${KMIPKIT_RELEASES_URL}/${_tag}")
        set(_work "${CMAKE_BINARY_DIR}/_kmipkit/download-${_top}")
        file(REMOVE_RECURSE "${_work}")
        file(DOWNLOAD "${_release}/${_sums}" "${_work}/SHA256SUMS" TLS_VERIFY ON STATUS _status)
        list(GET _status 0 _code)
        if(NOT _code EQUAL 0)
            message(FATAL_ERROR "${_release}/${_sums}: ${_status} (is there such a release?)")
        endif()
        set(_sum "")
        file(STRINGS "${_work}/SHA256SUMS" _lines)
        foreach(_line IN LISTS _lines)
            if(_line MATCHES "^([0-9a-fA-F]+)[ \t]+\\*?(.+)$" AND CMAKE_MATCH_2 STREQUAL _archive)
                string(LENGTH "${CMAKE_MATCH_1}" _length)
                if(_length EQUAL 64)
                    set(_sum "${CMAKE_MATCH_1}")
                endif()
            endif()
        endforeach()
        if(NOT _sum)
            message(FATAL_ERROR "${_release}/${_sums} has no SHA-256 of ${_archive}")
        endif()
        file(DOWNLOAD "${_release}/${_archive}" "${_work}/${_archive}" TLS_VERIFY ON
            EXPECTED_HASH SHA256=${_sum} STATUS _status)
        list(GET _status 0 _code)
        if(NOT _code EQUAL 0)
            message(FATAL_ERROR "${_release}/${_archive}: ${_status}")
        endif()
        # CMake unpacks what an archive says, paths out of it and links
        # included: each entry is checked first. Only files, directories and
        # links to a file beside them, all under the archive's directory.
        execute_process(COMMAND "${CMAKE_COMMAND}" -E tar tvf "${_work}/${_archive}"
            OUTPUT_VARIABLE _listing RESULT_VARIABLE _result)
        if(NOT _result EQUAL 0)
            message(FATAL_ERROR "${_archive}: cannot be read")
        endif()
        # Each line has to be one element of the list below, and these characters
        # change where a list of CMake is divided. No archive of the library
        # has them, nor a hard link.
        if(_listing MATCHES "[][;\\]|/\\.\\./| link to ")
            message(FATAL_ERROR "${_archive}: a hard link, or a name with [, ], ;, \\ or ..: refused")
        endif()
        string(REPLACE "\n" ";" _entries "${_listing}")
        foreach(_entry IN LISTS _entries)
            if(_entry STREQUAL "")
                continue()
            endif()
            if(NOT _entry MATCHES "^([-dl])[^ ]* +[^ ]+ +[^ ]+ +[^ ]+ +[^ ]+ +[^ ]+ +[^ ]+ +[^ ]+ +(.+)$")
                message(FATAL_ERROR "${_archive}: an entry of a kind an archive of the library does not have: ${_entry}")
            endif()
            set(_kind "${CMAKE_MATCH_1}")
            set(_path "${CMAKE_MATCH_2}")
            set(_target "")
            if(_kind STREQUAL "l" AND _path MATCHES "^(.+) -> (.+)$")
                set(_path "${CMAKE_MATCH_1}")
                set(_target "${CMAKE_MATCH_2}")
                if(NOT _target MATCHES "^[A-Za-z0-9._+-]+$" OR _target MATCHES "^\\.+$")
                    message(FATAL_ERROR "${_archive}: the link ${_path} points to ${_target}, outside its directory: refused")
                endif()
            endif()
            if(_path MATCHES "(^|/)\\.\\.(/|$)" OR _path MATCHES "\\\\|:"
                    OR NOT (_path STREQUAL "${_top}" OR _path MATCHES "^${_top_pattern}/"))
                message(FATAL_ERROR "${_archive}: the entry ${_path} is outside the archive's directory: refused")
            endif()
        endforeach()
        file(ARCHIVE_EXTRACT INPUT "${_work}/${_archive}" DESTINATION "${_work}/unpacked")
        if(NOT EXISTS "${_work}/unpacked/${_top}")
            message(FATAL_ERROR "${_archive}: no directory ${_top} in it")
        endif()
        file(RENAME "${_work}/unpacked/${_top}" "${_dir}")
        file(REMOVE_RECURSE "${_work}")
        message(STATUS "${_archive}: checked against ${_sums} of ${_tag}, unpacked in ${_dir}")
    endif()
    set(${variable} "${_dir}" PARENT_SCOPE)
endfunction()
