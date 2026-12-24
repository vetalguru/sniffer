#include <gtest/gtest.h>
#include <string>

#include "sniffer/app.hpp"
#include "sniffer/error.hpp"

using sniffer::Options;
using sniffer::parseOptions;

namespace
{

std::string usageError(const std::vector<std::string>& arguments)
{
    try
    {
        parseOptions(arguments);
        return "no error";
    }
    catch(const sniffer::Error& error)
    {
        return error.what();
    }
}

TEST(Options, HaveDefaults)
{
    const Options options = parseOptions({"-r", "in.pcap"});
    EXPECT_EQ(options.action, Options::Action::Run);
    EXPECT_EQ(options.readFile, "in.pcap");
    EXPECT_TRUE(options.writeFile.empty());
    EXPECT_FALSE(options.count);
    EXPECT_FALSE(options.print.linkHeader);
    EXPECT_FALSE(options.print.hexDump);
    EXPECT_FALSE(options.print.utc);
}

TEST(Options, HaveShortAndLongForms)
{
    for(const Options& options :
        {parseOptions({"-exc5", "--utc", "-w", "out.pcap", "-r-"}),
         parseOptions({"--link", "--hex", "--count=5", "--utc", "--write", "out.pcap", "--read", "-"})})
    {
        EXPECT_EQ(options.readFile, "-");
        EXPECT_EQ(options.writeFile, "out.pcap");
        EXPECT_EQ(options.count, 5U);
        EXPECT_TRUE(options.print.linkHeader);
        EXPECT_TRUE(options.print.hexDump);
        EXPECT_TRUE(options.print.utc);
    }
}

TEST(Options, AskForHelpAndVersion)
{
    EXPECT_EQ(parseOptions({"-h"}).action, Options::Action::ShowHelp);
    EXPECT_EQ(parseOptions({"--help", "--nonsense"}).action, Options::Action::ShowHelp);
    EXPECT_EQ(parseOptions({"-V"}).action, Options::Action::ShowVersion);
}

TEST(Options, ExplainMistakes)
{
    EXPECT_EQ(usageError({}), "no capture file; use -r <file>");
    EXPECT_EQ(usageError({"-r"}), "option -r needs a value");
    EXPECT_EQ(usageError({"--write"}), "option --write needs a value");
    EXPECT_EQ(usageError({"--nonsense"}), "unknown option --nonsense");
    EXPECT_EQ(usageError({"-r", "a", "nonsense"}), "filter: \"nonsense\" is not known");
    for(const auto* count : {"0", "-1", "x", "5x", "", "99999999999999999999"})
    {
        EXPECT_EQ(usageError({"-r", "a", "-c", count}),
                  '"' + std::string(count) + "\" is not a number of packets");
    }
}

} // namespace
