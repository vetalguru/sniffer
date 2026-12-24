#include <iostream>
#include <unistd.h>

#include "sniffer/app.hpp"

// NOLINTNEXTLINE(bugprone-exception-escape): only making the arguments can throw
int main(int argc, char* argv[])
{
    const int terminal = isatty(STDOUT_FILENO) != 0 ? STDOUT_FILENO : -1;
    return sniffer::run({argv + 1, argv + argc},
                        {.in = std::cin, .out = std::cout, .err = std::cerr, .terminal = terminal});
}
