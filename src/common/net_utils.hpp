#pragma once
#include <string>
#include <vector>

namespace landrop {

enum class NicKind {
    PhysicalLan,
    VirtualLan,
    Other
};

struct NetworkInterface {
    std::string name;
    std::string description;
    std::string ip;
    std::string broadcast;
    NicKind kind = NicKind::Other;
    std::string tag;
};

std::vector<NetworkInterface> list_ipv4_interfaces();
std::string get_local_hostname();
std::string nic_kind_to_string(NicKind kind);

} // namespace landrop
