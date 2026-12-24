#include "sniffer/privileges.hpp"

#include <array>
#include <cerrno>
#include <cstring>
#include <grp.h>
#include <linux/capability.h>
#include <pwd.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "sniffer/error.hpp"

namespace sniffer
{

namespace
{

void switchUser(const std::string& user)
{
    errno = 0;
    const passwd* entry = getpwnam(user.c_str());
    if(entry == nullptr)
    {
        throw Error("there is no user \"" + user + "\" to switch to; choose another one with --user");
    }
    // The order matters: without root the groups can no longer be changed.
    if(setgroups(0, nullptr) != 0 || setgid(entry->pw_gid) != 0 || setuid(entry->pw_uid) != 0)
    {
        throw Error("cannot switch to user \"" + user + "\": " + std::strerror(errno) +
                    "; \"--user root\" keeps root");
    }
}

} // namespace

void dropPrivileges(const std::string& user)
{
    if(user == "root")
    {
        return;
    }
    if(geteuid() == 0)
    {
        switchUser(user);
    }
    __user_cap_header_struct header{.version = _LINUX_CAPABILITY_VERSION_3, .pid = 0};
    const std::array<__user_cap_data_struct, _LINUX_CAPABILITY_U32S_3> none{};
    if(syscall(SYS_capset, &header, none.data()) != 0 || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
    {
        throw Error(std::string("cannot give up capabilities: ") + std::strerror(errno));
    }
}

} // namespace sniffer
