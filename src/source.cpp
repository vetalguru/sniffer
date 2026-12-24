#include "sniffer/source.hpp"

#include <cerrno>
#include <csignal>
#include <cstring>
#include <fstream>
#include <sys/signalfd.h>

#include "sniffer/error.hpp"

namespace sniffer
{

namespace
{

std::ifstream openBinary(const std::string& path)
{
    std::ifstream file;
    if(path != "-")
    {
        file.open(path, std::ios::binary);
        if(!file)
        {
            throw Error("cannot open " + path + ": " + std::strerror(errno));
        }
    }
    return file;
}

class FileSource final : public FrameSource
{
public:
    FileSource(const std::string& path, std::istream& standardInput)
        : m_file(openBinary(path))
        , m_reader(path == "-" ? standardInput : m_file)
    {
    }

    [[nodiscard]] LinkType linkType() const override { return m_reader.linkType(); }
    [[nodiscard]] Resolution resolution() const override { return m_reader.resolution(); }

    ReadResult next(Frame& frame, std::optional<std::chrono::milliseconds> /*timeout*/) override
    {
        const auto read = m_reader.next();
        frame = read.value_or(Frame());
        return read ? ReadResult::Frame : ReadResult::End;
    }

private:
    std::ifstream m_file;
    PcapReader m_reader;
};

/// Turns the signals that end a program into a readable descriptor.
Descriptor catchStopSignals()
{
    sigset_t signals{};
    sigemptyset(&signals);
    for(const int signal : {SIGINT, SIGTERM, SIGHUP})
    {
        sigaddset(&signals, signal);
    }
    pthread_sigmask(SIG_BLOCK, &signals, nullptr);
    return Descriptor(signalfd(-1, &signals, SFD_CLOEXEC));
}

class InterfaceSource final : public FrameSource
{
public:
    explicit InterfaceSource(const CaptureOptions& options)
        : m_capture(options)
        , m_stop(catchStopSignals())
    {
    }

    [[nodiscard]] LinkType linkType() const override { return m_capture.linkType(); }
    [[nodiscard]] Resolution resolution() const override { return Resolution::Microseconds; }

    ReadResult next(Frame& frame, std::optional<std::chrono::milliseconds> timeout) override
    {
        return m_capture.next(frame, m_stop.get(), timeout);
    }

    std::optional<CaptureStatistics> statistics() override { return m_capture.statistics(); }

private:
    Capture m_capture;
    Descriptor m_stop;
};

} // namespace

std::unique_ptr<FrameSource> openFile(const std::string& path, std::istream& standardInput)
{
    return std::make_unique<FileSource>(path, standardInput);
}

std::unique_ptr<FrameSource> openInterface(const CaptureOptions& options)
{
    return std::make_unique<InterfaceSource>(options);
}

} // namespace sniffer
