# Debian and Ubuntu ship GoogleTest as sources too. Cross builds need them, as the libraries are for the host.
set(SNIFFER_GTEST_SOURCE "" CACHE PATH "Build GoogleTest from this directory instead of using the installed one")
if(SNIFFER_GTEST_SOURCE)
    set(INSTALL_GTEST OFF)
    set(BUILD_GMOCK OFF)
    add_subdirectory(${SNIFFER_GTEST_SOURCE} googletest EXCLUDE_FROM_ALL SYSTEM)
else()
    find_package(GTest REQUIRED)
endif()
include(GoogleTest)

add_executable(sniffer_tests
    address_test.cpp
    app_test.cpp
    application_test.cpp
    bytes_test.cpp
    capture_test.cpp
    decode_test.cpp
    dns_test.cpp
    filter_test.cpp
    monitor_test.cpp
    names_test.cpp
    options_test.cpp
    pcap_test.cpp
    printer_test.cpp
    protocols_test.cpp
    quic_test.cpp
    report_test.cpp
    traffic_test.cpp)
target_compile_definitions(sniffer_tests PRIVATE SNIFFER_TEST_DATA="${CMAKE_CURRENT_SOURCE_DIR}/data")
target_link_libraries(sniffer_tests PRIVATE sniffer_core GTest::gtest_main)
if(SNIFFER_COVERAGE)
    target_compile_definitions(sniffer_tests PRIVATE SNIFFER_COVERAGE)
endif()
gtest_discover_tests(sniffer_tests DISCOVERY_TIMEOUT 60)

add_test(NAME program_runs COMMAND sniffer --utc -c 1 -r ${CMAKE_CURRENT_SOURCE_DIR}/data/home.pcap)
set_tests_properties(program_runs PROPERTIES
    PASS_REGULAR_EXPRESSION "^22:13:20\\.000000 ARP who-has 192\\.0\\.2\\.1 tell 192\\.0\\.2\\.10\n$")

# The same filters must choose the same packets in tcpdump. Without tcpdump this check is left to the CI.
find_program(TCPDUMP tcpdump)
if(TCPDUMP)
    add_test(NAME filters_match_tcpdump
        COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/compare_filters.sh $<TARGET_FILE:sniffer> ${TCPDUMP}
                ${CMAKE_CURRENT_SOURCE_DIR}/data)
endif()
