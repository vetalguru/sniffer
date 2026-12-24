#include <iostream>

#include "sniffer/app.hpp"

// NOLINTNEXTLINE(bugprone-exception-escape): only making the arguments can throw
int main(int argc, char* argv[])
{
    return sniffer::run({argv + 1, argv + argc}, {.in = std::cin, .out = std::cout, .err = std::cerr});
}
