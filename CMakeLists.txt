cmake_minimum_required(VERSION 3.16)
project(unhide-tool VERSION 2.0.0 LANGUAGES CXX)

if(NOT WIN32)
    message(FATAL_ERROR "unhide-tool uses Windows-only APIs (PSAPI, Toolhelp32, NTDLL, User32) and cannot be built for this platform.")
endif()

option(UNHIDE_BUILD_TESTS "Build unhide-tool unit tests" ON)

set(THREADS_PREFER_PTHREAD_FLAG ON)
find_package(Threads REQUIRED)

# Pure classification logic and PID-range generation - no Windows API
# dependency. Kept as its own object library so the test binaries don't
# need to link the Windows-only collectors/CLI code at all.
add_library(unhide_analysis OBJECT src/analysis.cpp src/pid_range.cpp)
target_include_directories(unhide_analysis PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
)
target_compile_features(unhide_analysis PUBLIC cxx_std_17)

# CLI parsing and JSON rendering - also no Windows API dependency.
add_library(unhide_cli OBJECT src/cli.cpp)
target_include_directories(unhide_cli PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src>
)
target_compile_features(unhide_cli PUBLIC cxx_std_17)

# Windows-API-touching collectors and the scan orchestrator.
add_library(unhide_core OBJECT src/collectors.cpp src/scanner.cpp)
target_include_directories(unhide_core PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src>
)
target_compile_features(unhide_core PUBLIC cxx_std_17)
target_link_libraries(unhide_core PUBLIC psapi.lib user32.lib advapi32.lib Threads::Threads)

add_executable(unhide-tool src/main.cpp)
target_link_libraries(unhide-tool PRIVATE unhide_analysis unhide_cli unhide_core)

if(MSVC)
    target_compile_options(unhide-tool PRIVATE /W4)
    target_compile_options(unhide_analysis PRIVATE /W4)
    target_compile_options(unhide_cli PRIVATE /W4)
    target_compile_options(unhide_core PRIVATE /W4)
else()
    target_compile_options(unhide-tool PRIVATE -Wall -Wextra)
    target_compile_options(unhide_analysis PRIVATE -Wall -Wextra)
    target_compile_options(unhide_cli PRIVATE -Wall -Wextra)
    target_compile_options(unhide_core PRIVATE -Wall -Wextra)
endif()

if(UNHIDE_BUILD_TESTS)
    enable_testing()

    add_executable(test_analysis tests/test_analysis.cpp)
    target_link_libraries(test_analysis PRIVATE unhide_analysis)
    add_test(NAME test_analysis COMMAND test_analysis)

    add_executable(test_cli tests/test_cli.cpp)
    target_link_libraries(test_cli PRIVATE unhide_cli unhide_analysis)
    add_test(NAME test_cli COMMAND test_cli)

    add_executable(test_pid_range tests/test_pid_range.cpp)
    target_link_libraries(test_pid_range PRIVATE unhide_analysis)
    add_test(NAME test_pid_range COMMAND test_pid_range)
endif()
