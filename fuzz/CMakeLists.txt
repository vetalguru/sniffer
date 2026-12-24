if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "Fuzzers need clang")
endif()

foreach(name application decode dns filter pcap report)
    add_executable(fuzz_${name} fuzz_${name}.cpp)
    target_link_libraries(fuzz_${name} PRIVATE sniffer_core)
    target_link_options(fuzz_${name} PRIVATE -fsanitize=fuzzer)
endforeach()
target_include_directories(fuzz_application PRIVATE ../tests) # builds packets as the tests do
