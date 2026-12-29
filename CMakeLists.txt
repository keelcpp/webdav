cmake_minimum_required(VERSION 3.21)
project(keel_webdav VERSION 1.0.0 LANGUAGES CXX)

option(KEEL_WEBDAV_NO_EXCEPTIONS_RTTI "Compile keel_webdav without C++ exceptions and RTTI" OFF)
option(KEEL_WEBDAV_WARNINGS_AS_ERRORS "Treat compiler warnings as errors in keel_webdav" ${PROJECT_IS_TOP_LEVEL})
option(KEEL_WEBDAV_BUILD_TESTS "Build keel_webdav unit tests and header purity checks" ${PROJECT_IS_TOP_LEVEL})

if(NOT TARGET keel::keel AND NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../keel/CMakeLists.txt")
    find_package(keel 1.5.0 QUIET CONFIG)
endif()
if(NOT TARGET keel::keel)
    include(FetchContent)
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../keel/CMakeLists.txt" AND NOT DEFINED FETCHCONTENT_SOURCE_DIR_KEEL)
        set(FETCHCONTENT_SOURCE_DIR_KEEL "${CMAKE_CURRENT_SOURCE_DIR}/../keel" CACHE PATH "Local keel checkout")
    endif()
    if(KEEL_WEBDAV_NO_EXCEPTIONS_RTTI)
        set(KEEL_NO_EXCEPTIONS_RTTI ON CACHE BOOL "" FORCE)
    endif()
    set(KEEL_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    set(KEEL_BUILD_BENCHMARKS OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(
        keel
        GIT_REPOSITORY https://github.com/keelcpp/keel.git
        GIT_TAG        ae19d1df2e6d54af7fe0404ee469b5ac65815c60
    )
    FetchContent_MakeAvailable(keel)
endif()

if(NOT TARGET keel::xml AND NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../xml/CMakeLists.txt")
    find_package(keel_xml QUIET CONFIG)
    if(TARGET keel::keel_xml AND NOT TARGET keel::xml)
        add_library(keel::xml ALIAS keel::keel_xml)
    endif()
endif()
if(NOT TARGET keel::xml)
    include(FetchContent)
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../xml/CMakeLists.txt" AND NOT DEFINED FETCHCONTENT_SOURCE_DIR_KEEL_XML)
        set(FETCHCONTENT_SOURCE_DIR_KEEL_XML "${CMAKE_CURRENT_SOURCE_DIR}/../xml" CACHE PATH "Local keel_xml checkout")
    endif()
    if(KEEL_WEBDAV_NO_EXCEPTIONS_RTTI)
        set(KEEL_XML_NO_EXCEPTIONS_RTTI ON CACHE BOOL "" FORCE)
    endif()
    set(KEEL_XML_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(
        keel_xml
        GIT_REPOSITORY https://github.com/keelcpp/xml.git
        GIT_TAG        main
    )
    FetchContent_MakeAvailable(keel_xml)
endif()

if(NOT TARGET keel::net AND NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../net/CMakeLists.txt")
    find_package(keel_net QUIET CONFIG)
    if(TARGET keel::keel_net AND NOT TARGET keel::net)
        add_library(keel::net ALIAS keel::keel_net)
    endif()
endif()
if(NOT TARGET keel::net)
    include(FetchContent)
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../net/CMakeLists.txt" AND NOT DEFINED FETCHCONTENT_SOURCE_DIR_KEEL_NET)
        set(FETCHCONTENT_SOURCE_DIR_KEEL_NET "${CMAKE_CURRENT_SOURCE_DIR}/../net" CACHE PATH "Local keel_net checkout")
    endif()
    if(KEEL_WEBDAV_NO_EXCEPTIONS_RTTI)
        set(KEEL_NET_NO_EXCEPTIONS_RTTI ON CACHE BOOL "" FORCE)
    endif()
    set(KEEL_NET_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(
        keel_net
        GIT_REPOSITORY https://github.com/keelcpp/net.git
        GIT_TAG        35aec67766abb3a9d9eec6244c4833b5d247e010
    )
    FetchContent_MakeAvailable(keel_net)
endif()

if(NOT TARGET keel::crypto AND NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../crypto/CMakeLists.txt")
    find_package(keel_crypto QUIET CONFIG)
    if(TARGET keel::keel_crypto AND NOT TARGET keel::crypto)
        add_library(keel::crypto ALIAS keel::keel_crypto)
    endif()
endif()
if(NOT TARGET keel::crypto)
    include(FetchContent)
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../crypto/CMakeLists.txt" AND NOT DEFINED FETCHCONTENT_SOURCE_DIR_KEEL_CRYPTO)
        set(FETCHCONTENT_SOURCE_DIR_KEEL_CRYPTO "${CMAKE_CURRENT_SOURCE_DIR}/../crypto" CACHE PATH "Local keel_crypto checkout")
    endif()
    if(KEEL_WEBDAV_NO_EXCEPTIONS_RTTI)
        set(KEEL_CRYPTO_NO_EXCEPTIONS_RTTI ON CACHE BOOL "" FORCE)
    endif()
    set(KEEL_CRYPTO_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(
        keel_crypto
        GIT_REPOSITORY https://github.com/keelcpp/crypto.git
        GIT_TAG        main
    )
    FetchContent_MakeAvailable(keel_crypto)
endif()

set(KEEL_WEBDAV_SOURCES
    src/protocol.cpp
    src/vfs.cpp
    src/client.cpp
    src/server.cpp
)

add_library(keel_webdav STATIC ${KEEL_WEBDAV_SOURCES})
add_library(keel::webdav ALIAS keel_webdav)

target_link_libraries(keel_webdav
    PUBLIC keel::keel keel::xml keel::net
    PRIVATE keel::crypto
)

target_compile_features(keel_webdav PUBLIC cxx_std_20)
set_target_properties(keel_webdav PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
    POSITION_INDEPENDENT_CODE ON
)

target_include_directories(keel_webdav PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)

if(MSVC)
    if(KEEL_WEBDAV_NO_EXCEPTIONS_RTTI)
        string(REGEX REPLACE "/EH[a-z]+" "" CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")
        string(REGEX REPLACE "/GR" "" CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")
        target_compile_options(keel_webdav PUBLIC /EHs-c- /GR-)
        target_compile_definitions(keel_webdav PUBLIC _HAS_EXCEPTIONS=0)
    endif()
else()
    if(KEEL_WEBDAV_NO_EXCEPTIONS_RTTI)
        target_compile_options(keel_webdav PUBLIC -fno-exceptions -fno-rtti)
    endif()
endif()

if(KEEL_WEBDAV_BUILD_TESTS)
    enable_testing()
endif()

keel_enforce_guidelines(keel_webdav
    SCOPE ALL
    BAN_STL ON
    BAN_RAW_INTS ALL
    BAN_RAW_FLOATS ALL
    BAN_ARITHMETIC_STATIC_CAST ALL
    ALLOW_STDEXCEPT OFF
    HEADERS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/include"
    SCAN_DIRS "${CMAKE_CURRENT_SOURCE_DIR}/src"
    STANDALONE_HEADERS ${KEEL_WEBDAV_BUILD_TESTS}
    TEST_NAME test_guidelines_headers
    WARNINGS ON
    WARNINGS_AS_ERRORS ${KEEL_WEBDAV_WARNINGS_AS_ERRORS}
)

include(CMakePackageConfigHelpers)
install(TARGETS keel_webdav EXPORT keel_webdavTargets
    ARCHIVE DESTINATION lib
    LIBRARY DESTINATION lib
    RUNTIME DESTINATION bin
)
install(DIRECTORY include/keel DESTINATION include)
install(EXPORT keel_webdavTargets
    FILE keel_webdavTargets.cmake
    NAMESPACE keel::
    DESTINATION lib/cmake/keel_webdav
)
configure_package_config_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/keel_webdavConfig.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/keel_webdavConfig.cmake"
    INSTALL_DESTINATION lib/cmake/keel_webdav
)
write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/keel_webdavConfigVersion.cmake"
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMinorVersion
)
install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/keel_webdavConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/keel_webdavConfigVersion.cmake"
    DESTINATION lib/cmake/keel_webdav
)

if(KEEL_WEBDAV_BUILD_TESTS)
    add_executable(test_webdav tests/test_webdav.cpp)
    target_link_libraries(test_webdav PRIVATE keel::webdav keel::crypto)
    keel_enforce_guidelines(test_webdav
        SCOPE ALL
        BAN_STL ON
        BAN_RAW_INTS ALL
        BAN_RAW_FLOATS ALL
        BAN_ARITHMETIC_STATIC_CAST ALL
        ALLOW_STDEXCEPT OFF
        WARNINGS ON
        WARNINGS_AS_ERRORS ${KEEL_WEBDAV_WARNINGS_AS_ERRORS}
    )
    add_test(NAME test_webdav COMMAND test_webdav)

    set(KEEL_WEBDAV_DEP_INC_CLEAN "")
    foreach(_DEP_TGT keel::keel keel::xml keel::net)
        get_target_property(_DEP_INCS ${_DEP_TGT} INTERFACE_INCLUDE_DIRECTORIES)
        foreach(IDIR IN LISTS _DEP_INCS)
            string(REGEX REPLACE "\\$<BUILD_INTERFACE:([^>]+)>" "\\1" IDIR_STRIPPED "${IDIR}")
            if(NOT IDIR_STRIPPED MATCHES "\\$<INSTALL_INTERFACE:" AND EXISTS "${IDIR_STRIPPED}")
                list(APPEND KEEL_WEBDAV_DEP_INC_CLEAN "${IDIR_STRIPPED}")
            endif()
        endforeach()
    endforeach()
    list(REMOVE_DUPLICATES KEEL_WEBDAV_DEP_INC_CLEAN)
    string(REPLACE ";" "|" KEEL_DEP_INC_JOINED "${KEEL_WEBDAV_DEP_INC_CLEAN}")
    string(REPLACE ";" "|" KEEL_STD_INC_JOINED "${CMAKE_CXX_STANDARD_INCLUDE_DIRECTORIES}")

    add_test(
        NAME test_header_purity
        COMMAND ${CMAKE_COMMAND}
            "-DKEEL_INCLUDE_DIR=${CMAKE_CURRENT_SOURCE_DIR}/include"
            "-DKEEL_DEP_INC_DIRS=${KEEL_DEP_INC_JOINED}"
            "-DCOMPILER_PATH=${CMAKE_CXX_COMPILER}"
            "-DCOMPILER_ID=${CMAKE_CXX_COMPILER_ID}"
            "-DSTD_INC_DIRS=${KEEL_STD_INC_JOINED}"
            "-DCMAKE_BINARY_DIR=${CMAKE_CURRENT_BINARY_DIR}"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/CheckHeaderPurity.cmake"
    )

    find_package(Python3 COMPONENTS Interpreter QUIET)
    if(Python3_Interpreter_FOUND)
        add_test(
            NAME test_verify_reference
            COMMAND ${Python3_EXECUTABLE}
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/verify_reference.py"
                "$<TARGET_FILE:test_webdav>"
        )
    endif()
endif()
