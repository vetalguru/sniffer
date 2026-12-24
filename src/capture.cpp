// See packet(7).

#include "sniffer/capture.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <ctime>
#include <linux/filter.h>
#include <linux/if_packet.h>
#include <memory>
#include <net/if.h>
#include <net/if_arp.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <utility>
#include <vector>

// After the headers of the C library, which it would clash with otherwise.
#include <linux/if_ether.h>

#include "sniffer/error.hpp"

namespace sniffer
{

namespace
{

constexpr std::size_t vlanTagSize = 4;
/// Enough for a fraction of a second at gigabit speed. The kernel limits it for programs without root.
constexpr int receiveBufferSize = 8 * 1024 * 1024;

std::string explain(const std::string& problem, int error)
{
    return problem + ": " + std::strerror(error);
}

template <typename Value>
bool setOption(int socket, int level, int name, const Value& value)
{
    return setsockopt(socket, level, name, &value, sizeof value) == 0;
}

/// Returns the index and the hardware type of an interface.
std::pair<int, unsigned> findInterface(int socket, const std::string& name)
{
    ifreq request{};
    name.copy(static_cast<char*>(request.ifr_name), IFNAMSIZ - 1);
    if(name.size() < IFNAMSIZ && ioctl(socket, SIOCGIFHWADDR, &request) == 0)
    {
        const unsigned hardware = request.ifr_hwaddr.sa_family;
        if(ioctl(socket, SIOCGIFINDEX, &request) == 0)
        {
            return {request.ifr_ifindex, hardware};
        }
    }
    throw Error("there is no interface \"" + name + "\"; -D lists them");
}

/// Has the kernel copy only the start of each frame. This is a one-line BPF program: "return length".
bool limitLength(int socket, std::uint32_t length)
{
    sock_filter instruction{.code = BPF_RET | BPF_K, .jt = 0, .jf = 0, .k = length};
    const sock_fprog program{.len = 1, .filter = &instruction};
    return setOption(socket, SOL_SOCKET, SO_ATTACH_FILTER, program);
}

} // namespace

/// Memory for frames that are received by one system call. Under load this is much cheaper than a call for
/// each.
struct Capture::Batch
{
    struct Slot
    {
        alignas(cmsghdr)
            std::array<char, CMSG_SPACE(sizeof(tpacket_auxdata)) + CMSG_SPACE(sizeof(timespec))> control;
        iovec vector;
    };

    explicit Batch(std::size_t snapLength)
        : frameSize(vlanTagSize + snapLength)
        , messages(std::clamp<std::size_t>(memoryLimit / frameSize, 1, 64))
        , slots(messages.size())
        // Memory that is never written to costs nothing, so it is not cleared.
        // NOLINTNEXTLINE(modernize-avoid-c-arrays)
        , memory(std::make_unique_for_overwrite<std::uint8_t[]>(messages.size() * frameSize))
    {
    }

    /// The space of a frame, which starts with room for a VLAN tag.
    [[nodiscard]] std::span<std::uint8_t> space(std::size_t index) const
    {
        return {&memory[index * frameSize], frameSize};
    }

    static constexpr std::size_t memoryLimit = 4'194'304;

    std::size_t frameSize;
    std::vector<mmsghdr> messages;
    std::vector<Slot> slots;
    std::unique_ptr<std::uint8_t[]> memory; // NOLINT(modernize-avoid-c-arrays)
    std::size_t received = 0;
    std::size_t taken = 0;
};

LinkType linkTypeOfHardware(unsigned hardware)
{
    switch(hardware)
    {
    case ARPHRD_ETHER:
    case ARPHRD_LOOPBACK:
        return LinkType::Ethernet;
    case ARPHRD_NONE: // WireGuard, OpenVPN, Tailscale
    case ARPHRD_RAWIP:
        return LinkType::Raw;
    default:
        throw Error("interfaces of hardware type " + std::to_string(hardware) + " are not supported");
    }
}

Bytes restoreVlanTag(std::span<std::uint8_t> buffer, std::uint16_t type, std::uint16_t tag)
{
    constexpr std::size_t addresses = 2 * MacAddress::size;
    if(buffer.size() < vlanTagSize + addresses)
    {
        return buffer.subspan(std::min(vlanTagSize, buffer.size()));
    }
    std::copy_n(buffer.begin() + vlanTagSize, addresses, buffer.begin());
    buffer[addresses] = static_cast<std::uint8_t>(type >> 8U);
    buffer[addresses + 1] = static_cast<std::uint8_t>(type);
    buffer[addresses + 2] = static_cast<std::uint8_t>(tag >> 8U);
    buffer[addresses + 3] = static_cast<std::uint8_t>(tag);
    return buffer;
}

Capture::Capture(const CaptureOptions& options)
    : m_interface(options.interface)
    // With protocol 0 nothing arrives until bind() names the interface; otherwise frames of other interfaces
    // would slip in.
    , m_socket(socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, 0))
{
    const int descriptor = m_socket.get();
    if(descriptor < 0)
    {
        if(errno == EPERM || errno == EACCES)
        {
            throw Error("capturing needs root or the CAP_NET_RAW capability");
        }
        throw Error(explain("cannot open a packet socket", errno));
    }
    const auto [index, hardware] = findInterface(descriptor, m_interface);
    m_linkType = linkTypeOfHardware(hardware);

    if(!setOption(descriptor, SOL_SOCKET, SO_RCVBUFFORCE, receiveBufferSize))
    {
        setOption(descriptor, SOL_SOCKET, SO_RCVBUF, receiveBufferSize);
    }
    sockaddr_ll address{};
    address.sll_family = AF_PACKET;
    address.sll_protocol = htons(ETH_P_ALL);
    address.sll_ifindex = index;
    packet_mreq membership{};
    membership.mr_ifindex = index;
    membership.mr_type = PACKET_MR_PROMISC;
    // On the loopback interface every frame is seen going out and coming in; once is enough.
    const int ignoreOutgoing = hardware == ARPHRD_LOOPBACK ? 1 : 0;
    // bind() goes last but one: frames that came before the filter was set would be too long.
    if(!setOption(descriptor, SOL_SOCKET, SO_TIMESTAMPNS, 1) ||
       !setOption(descriptor, SOL_PACKET, PACKET_AUXDATA, 1) ||
       !setOption(descriptor, SOL_PACKET, PACKET_IGNORE_OUTGOING, ignoreOutgoing) ||
       !limitLength(descriptor, options.snapLength) ||
       // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast): this is how the sockets API works
       bind(descriptor, reinterpret_cast<const sockaddr*>(&address), sizeof address) != 0 ||
       (options.promiscuous && !setOption(descriptor, SOL_PACKET, PACKET_ADD_MEMBERSHIP, membership)))
    {
        throw Error(explain("cannot capture on " + m_interface, errno));
    }
    m_batch = std::make_unique<Batch>(options.snapLength);
}

Capture::~Capture() = default;

void Capture::failToReceive(int error) const
{
    if(error == ENETDOWN)
    {
        throw Error("interface " + m_interface + " is down");
    }
    throw Error(explain("cannot read from " + m_interface, error));
}

ReadResult Capture::next(Frame& frame, int stop, std::optional<std::chrono::milliseconds> timeout)
{
    if(m_batch->taken == m_batch->received)
    {
        std::array<pollfd, 2> descriptors{{{.fd = m_socket.get(), .events = POLLIN, .revents = 0},
                                           {.fd = stop, .events = POLLIN, .revents = 0}}};
        const int wait = timeout ? static_cast<int>(timeout->count()) : -1;
        const int ready = poll(descriptors.data(), descriptors.size(), wait);
        if(ready < 0 && errno != EINTR)
        {
            failToReceive(errno);
        }
        if(ready > 0 && descriptors[1].revents != 0)
        {
            return ReadResult::End;
        }
        if(ready <= 0 || !receive())
        {
            return ReadResult::Timeout;
        }
    }
    frame = describeFrame(m_batch->taken++);
    return ReadResult::Frame;
}

bool Capture::receive()
{
    Batch& batch = *m_batch;
    batch.taken = 0;
    batch.received = 0;
    for(std::size_t i = 0; i < batch.messages.size(); ++i)
    {
        const auto space = batch.space(i).subspan(vlanTagSize);
        Batch::Slot& slot = batch.slots[i];
        slot.vector = {.iov_base = space.data(), .iov_len = space.size()};
        msghdr& message = batch.messages[i].msg_hdr;
        message = {};
        message.msg_iov = &slot.vector;
        message.msg_iovlen = 1;
        message.msg_control = slot.control.data();
        message.msg_controllen = slot.control.size();
    }
    const int count = recvmmsg(m_socket.get(), batch.messages.data(),
                               static_cast<unsigned>(batch.messages.size()), MSG_DONTWAIT, nullptr);
    if(count >= 0)
    {
        batch.received = static_cast<std::size_t>(count);
        return true;
    }
    if(errno != EAGAIN)
    {
        failToReceive(errno);
    }
    return false;
}

Frame Capture::describeFrame(std::size_t index)
{
    mmsghdr& received = m_batch->messages[index];
    tpacket_auxdata auxiliary{};
    timespec time{};
    for(cmsghdr* header = CMSG_FIRSTHDR(&received.msg_hdr); header != nullptr;
        header = CMSG_NXTHDR(&received.msg_hdr, header))
    {
        if(header->cmsg_level == SOL_PACKET && header->cmsg_type == PACKET_AUXDATA)
        {
            std::memcpy(&auxiliary, CMSG_DATA(header), sizeof auxiliary);
        }
        else if(header->cmsg_level == SOL_SOCKET && header->cmsg_type == SCM_TIMESTAMPNS)
        {
            std::memcpy(&time, CMSG_DATA(header), sizeof time);
        }
    }
    const auto space = m_batch->space(index).first(vlanTagSize + received.msg_len);
    Frame frame;
    frame.time = Timestamp(std::chrono::seconds(time.tv_sec) + std::chrono::nanoseconds(time.tv_nsec));
    frame.linkType = m_linkType;
    frame.originalLength = auxiliary.tp_len;
    frame.data = space.subspan(vlanTagSize);
    if((auxiliary.tp_status & TP_STATUS_VLAN_VALID) != 0 && m_linkType == LinkType::Ethernet)
    {
        const bool typeKnown = (auxiliary.tp_status & TP_STATUS_VLAN_TPID_VALID) != 0;
        frame.data = restoreVlanTag(space, typeKnown ? auxiliary.tp_vlan_tpid : ether_type::vlan,
                                    auxiliary.tp_vlan_tci);
        frame.originalLength += vlanTagSize;
    }
    return frame;
}

CaptureStatistics Capture::statistics()
{
    tpacket_stats counters{};
    socklen_t size = sizeof counters;
    // The kernel starts counting anew after each read.
    if(getsockopt(m_socket.get(), SOL_PACKET, PACKET_STATISTICS, &counters, &size) == 0)
    {
        m_statistics.received += counters.tp_packets;
        m_statistics.dropped += counters.tp_drops;
    }
    return m_statistics;
}

} // namespace sniffer
