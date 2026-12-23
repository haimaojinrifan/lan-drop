cmake_minimum_required(VERSION 3.16)
project(landrop VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(Threads REQUIRED)

set(GENERATED_DIR "${CMAKE_BINARY_DIR}/generated")
file(MAKE_DIRECTORY "${GENERATED_DIR}")
set(WEB_ASSETS_HEADER "${GENERATED_DIR}/web_assets.hpp")

add_custom_command(
    OUTPUT "${WEB_ASSETS_HEADER}"
    COMMAND ${CMAKE_COMMAND}
        -DWEB_DIR=${CMAKE_SOURCE_DIR}/web
        -DOUT_FILE=${WEB_ASSETS_HEADER}
        -P ${CMAKE_SOURCE_DIR}/cmake/embed_assets.cmake
    DEPENDS
        "${CMAKE_SOURCE_DIR}/cmake/embed_assets.cmake"
        "${CMAKE_SOURCE_DIR}/web/index.html"
        "${CMAKE_SOURCE_DIR}/web/style.css"
        "${CMAKE_SOURCE_DIR}/web/app.js"
    COMMENT "Embedding Web UI assets into web_assets.hpp"
)

add_custom_target(generate_web_assets DEPENDS "${WEB_ASSETS_HEADER}")

add_library(landrop_core STATIC
    third_party/qrcodegen/qrcodegen.cpp
    src/common/hash.cpp
    src/common/fs_utils.cpp
    src/common/net_utils.cpp
    src/core/auth_manager.cpp
    src/core/upload_store.cpp
    src/core/share_index.cpp
    src/core/discovery.cpp
    src/server/qr_terminal.cpp
    src/server/http_server.cpp
    src/client/cli_push.cpp
    src/client/cli_pull.cpp
)

add_dependencies(landrop_core generate_web_assets)

target_include_directories(landrop_core PUBLIC
    "${CMAKE_SOURCE_DIR}/src"
    "${CMAKE_SOURCE_DIR}/third_party"
    "${CMAKE_SOURCE_DIR}/third_party/httplib"
    "${CMAKE_SOURCE_DIR}/third_party/qrcodegen"
    "${GENERATED_DIR}"
)

target_compile_definitions(landrop_core PUBLIC
    CPPHTTPLIB_THREAD_POOL_COUNT=8
)

if(WIN32)
    target_compile_definitions(landrop_core PUBLIC
        _WIN32_WINNT=0x0A00
        NOMINMAX
        WIN32_LEAN_AND_MEAN
    )
    target_link_libraries(landrop_core PUBLIC ws2_32 iphlpapi Threads::Threads)
else()
    target_link_libraries(landrop_core PUBLIC Threads::Threads)
endif()

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(landrop_core PRIVATE -Wall -Wextra -Wno-unused-parameter)
endif()

add_executable(landrop src/main.cpp)
target_link_libraries(landrop PRIVATE landrop_core)

add_executable(landrop_tests tests/resumable_test.cpp)
target_link_libraries(landrop_tests PRIVATE landrop_core)

if(MINGW)
    target_link_options(landrop PRIVATE -static -static-libgcc -static-libstdc++)
    target_link_options(landrop_tests PRIVATE -static -static-libgcc -static-libstdc++)
endif()

enable_testing()
add_test(NAME resumable_e2e COMMAND landrop_tests)
