cmake_minimum_required(VERSION 3.22)

project(sniffer VERSION 0.1.0 DESCRIPTION "Passive network analyzer" LANGUAGES CXX)

if(PROJECT_IS_TOP_LEVEL AND NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

option(SNIFFER_BUILD_TESTS "Build the tests (needs GoogleTest)" ${PROJECT_IS_TOP_LEVEL})
option(SNIFFER_BUILD_FUZZERS "Build the libFuzzer targets (needs clang)" OFF)
option(SNIFFER_WERROR "Treat compiler warnings as errors" OFF)
option(SNIFFER_SANITIZE "Build with AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(SNIFFER_COVERAGE "Build for coverage measurement" OFF)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

add_library(sniffer_options INTERFACE)
# Members with default values may be left out of an initializer.
target_compile_options(sniffer_options INTERFACE
    -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion -Wold-style-cast
    -Wnon-virtual-dtor -Woverloaded-virtual -Wcast-align -Wno-missing-field-initializers
    $<$<BOOL:${SNIFFER_WERROR}>:-Werror>)
if(SNIFFER_SANITIZE)
    set(sanitizers -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
    target_compile_options(sniffer_options INTERFACE ${sanitizers})
    target_link_options(sniffer_options INTERFACE ${sanitizers})
endif()
if(SNIFFER_COVERAGE)
    target_compile_options(sniffer_options INTERFACE --coverage -O0)
    target_link_options(sniffer_options INTERFACE --coverage)
endif()

if(SNIFFER_BUILD_FUZZERS)
    target_compile_options(sniffer_options INTERFACE -fsanitize=fuzzer-no-link)
    target_link_options(sniffer_options INTERFACE -fsanitize=fuzzer-no-link)
endif()

add_library(sniffer_core STATIC
    src/address.cpp
    src/app.cpp
    src/application.cpp
    src/capture.cpp
    src/decode.cpp
    src/dns.cpp
    src/filter.cpp
    src/interfaces.cpp
    src/monitor.cpp
    src/names.cpp
    src/options.cpp
    src/pcap.cpp
    src/printer.cpp
    src/privileges.cpp
    src/protocols/binary.cpp
    src/protocols/dhcp.cpp
    src/protocols/quic.cpp
    src/protocols/quic_keys.cpp
    src/protocols/text_message.cpp
    src/protocols/tls.cpp
    src/report.cpp
    src/source.cpp
    src/text.cpp
    src/traffic.cpp)
target_include_directories(sniffer_core PUBLIC include)
target_link_libraries(sniffer_core PUBLIC sniffer_options)
set_source_files_properties(src/app.cpp PROPERTIES COMPILE_DEFINITIONS SNIFFER_VERSION="${PROJECT_VERSION}")

add_executable(sniffer src/main.cpp)
target_link_libraries(sniffer PRIVATE sniffer_core)
include(GNUInstallDirs)
install(TARGETS sniffer)

if(SNIFFER_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

if(SNIFFER_BUILD_FUZZERS)
    add_subdirectory(fuzz)
endif()
