#include "sniffer/app.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <sstream>
#include <string>
#include <unistd.h>

namespace
{

const std::string data = SNIFFER_TEST_DATA "/";

struct Result
{
    int code;
    std::string out;
    std::string err;
};

Result run(const std::vector<std::string>& arguments, const std::string& input = {})
{
    std::istringstream in(input);
    std::ostringstream out;
    std::ostringstream err;
    const int code = sniffer::run(arguments, {.in = in, .out = out, .err = err});
    return {.code = code, .out = out.str(), .err = err.str()};
}

std::string readFile(const std::string& path)
{
    std::ifstream file(path, std::ios::binary);
    EXPECT_TRUE(file) << path;
    return {std::istreambuf_iterator<char>(file), {}};
}

/// File name in a directory of its own, removed at the end of the test.
class TemporaryFile
{
public:
    TemporaryFile()
        : m_directory(std::filesystem::temp_directory_path() /
                      ("sniffer-" + std::to_string(::getpid()) + '-' +
                       testing::UnitTest::GetInstance()->current_test_info()->name()))
    {
        std::filesystem::create_directories(m_directory);
    }
    TemporaryFile(const TemporaryFile&) = delete;
    TemporaryFile(TemporaryFile&&) = delete;
    TemporaryFile& operator=(const TemporaryFile&) = delete;
    TemporaryFile& operator=(TemporaryFile&&) = delete;
    ~TemporaryFile()
    {
        std::error_code ignored;
        std::filesystem::remove_all(m_directory, ignored);
    }

    [[nodiscard]] std::string path() const { return m_directory / "file.pcap"; }

private:
    std::filesystem::path m_directory;
};

TEST(App, PrintsEveryKindOfPacket)
{
    const Result result = run({"--utc", "-r", data + "home.pcap"});
    EXPECT_EQ(result.code, 0);
    EXPECT_EQ(result.out, readFile(data + "home.txt"));
    EXPECT_EQ(result.err, "");
}

TEST(App, PrintsTheSameForAnotherFileLayout)
{
    EXPECT_EQ(run({"--utc", "-r", data + "home-big-endian-nano.pcap"}).out, readFile(data + "home.txt"));
}

TEST(App, PrintsCutPackets)
{
    EXPECT_EQ(run({"--utc", "-r", data + "snaplen.pcap"}).out, readFile(data + "snaplen.txt"));
}

TEST(App, PrintsProtocolsWithoutSecrets)
{
    const Result result = run({"--utc", "-r", data + "protocols.pcap"});
    EXPECT_EQ(result.out, readFile(data + "protocols.txt"));
    EXPECT_EQ(result.out.find("hunter2"), std::string::npos);
    EXPECT_NE(readFile(data + "protocols.pcap").find("hunter2"), std::string::npos) << "nothing was tested";
}

TEST(App, PrintsLinkHeadersAndBytes)
{
    EXPECT_EQ(run({"--utc", "-e", "-x", "-r", data + "raw.pcap"}).out, readFile(data + "raw-link-hex.txt"));
    EXPECT_EQ(run({"--utc", "-e", "-r", data + "home.pcap"}).out, readFile(data + "home-link.txt"));
}

TEST(App, StopsAfterCount)
{
    const std::string out = run({"-c", "3", "-r", data + "home.pcap"}).out;
    EXPECT_EQ(std::ranges::count(out, '\n'), 3);
}

TEST(App, FiltersPackets)
{
    // The words may come as one argument or as several; the count is of matching packets.
    const std::string expected =
        "22:13:20.250000 IP 192.0.2.10.40000 > 192.0.2.1.53: DNS 4660+ A? www.example.com. (33)\n";
    EXPECT_EQ(run({"--utc", "-r", data + "home.pcap", "dst port 53"}).out, expected);
    EXPECT_EQ(run({"--utc", "-c", "1", "-r", data + "home.pcap", "udp", "and", "port", "53"}).out, expected);
}

TEST(App, CopiesCaptures)
{
    const std::string original = readFile(data + "home.pcap");
    const TemporaryFile file;
    EXPECT_EQ(run({"-r", data + "home.pcap", "-w", file.path()}).code, 0);
    EXPECT_EQ(run({"--utc", "-r", file.path()}).out, readFile(data + "home.txt"));
    // Through the standard streams the copy is the same.
    EXPECT_EQ(run({"-r", "-", "-w", "-"}, original).out, readFile(file.path()));
}

TEST(App, ReportsMissingFiles)
{
    const Result missing = run({"-r", "/nonexistent/in.pcap"});
    EXPECT_EQ(missing.code, 1);
    EXPECT_EQ(missing.err, "sniffer: cannot open /nonexistent/in.pcap: No such file or directory\n");
    const Result output = run({"-r", data + "home.pcap", "-w", "/nonexistent/out.pcap"});
    EXPECT_EQ(output.code, 1);
    EXPECT_EQ(output.err, "sniffer: cannot open /nonexistent/out.pcap: No such file or directory\n");
}

TEST(App, ShowsPacketsBeforeDamage)
{
    std::string damaged = readFile(data + "home.pcap");
    damaged.pop_back();
    const Result result = run({"-r", "-"}, damaged);
    EXPECT_EQ(result.code, 1);
    EXPECT_EQ(std::ranges::count(result.out, '\n'), 24);
    EXPECT_NE(result.err.find("ends inside packet 25"), std::string::npos) << result.err;
}

TEST(App, ReportsUnwritableOutput)
{
    std::istringstream in;
    std::ostringstream out;
    std::ostringstream err;
    out.setstate(std::ios::badbit);
    EXPECT_EQ(sniffer::run({"-r", data + "home.pcap"}, {.in = in, .out = out, .err = err}), 1);
    EXPECT_EQ(err.str(), "sniffer: cannot write the output\n");
}

TEST(App, ListsInterfaces)
{
    const Result result = run({"-D"});
    EXPECT_EQ(result.code, 0);
    EXPECT_TRUE(result.out.starts_with("lo") || result.out.find("\nlo") != std::string::npos) << result.out;
}

TEST(App, ExplainsUsage)
{
    const Result help = run({"--help"});
    EXPECT_EQ(help.code, 0);
    EXPECT_TRUE(help.out.starts_with("Usage: sniffer -i"));
    EXPECT_TRUE(run({"--version"}).out.starts_with("sniffer "));
    const Result wrong = run({"--nonsense"});
    EXPECT_EQ(wrong.code, 2);
    EXPECT_EQ(wrong.err, "sniffer: unknown option --nonsense\nTry \"sniffer --help\".\n");
}

} // namespace
