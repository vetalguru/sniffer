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
    bytes_test.cpp
    decode_test.cpp
    dns_test.cpp)
target_link_libraries(sniffer_tests PRIVATE sniffer_core GTest::gtest_main)
gtest_discover_tests(sniffer_tests DISCOVERY_TIMEOUT 60)
