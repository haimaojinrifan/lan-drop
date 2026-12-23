#include "common/net_utils.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstring>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#else
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <unistd.h>
#endif

namespace landrop {

namespace {

std::string to_lower_ascii(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

bool contains_any(const std::string& hay, const std::vector<const char*>& needles) {
    for (const char* n : needles) {
        if (hay.find(n) != std::string::npos) return true;
    }
    return false;
}

#ifdef _WIN32
std::string wide_to_utf8(const wchar_t* w) {
    if (!w || !*w) return {};
    int len = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
    if (len <= 1) return {};
    std::string out(static_cast<std::size_t>(len - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w, -1, out.data(), len, nullptr, nullptr);
    return out;
}
#endif

void classify_nic(NetworkInterface& nic, uint32_t ip_host_order) {
    std::string combined = to_lower_ascii(nic.name + " " + nic.description);
    uint8_t a = static_cast<uint8_t>((ip_host_order >> 24) & 0xFF);
    uint8_t b = static_cast<uint8_t>((ip_host_order >> 16) & 0xFF);

    if (a == 26 || contains_any(combined, {"radmin"})) {
        nic.kind = NicKind::VirtualLan;
        nic.tag = "Radmin LAN";
        return;
    }
    if ((a == 100 && b >= 64 && b <= 127) || contains_any(combined, {"tailscale"})) {
        nic.kind = NicKind::VirtualLan;
        nic.tag = "Tailscale";
        return;
    }
    if (contains_any(combined, {"zerotier"})) {
        nic.kind = NicKind::VirtualLan;
        nic.tag = "ZeroTier";
        return;
    }
    if (contains_any(combined, {"wireguard", "wintun", "openvpn", "hamachi", "vpn"})) {
        nic.kind = NicKind::VirtualLan;
        nic.tag = "Virtual LAN / VPN";
        return;
    }
    if ((a == 198 && (b == 18 || b == 19)) ||
        contains_any(combined, {"clash", "mihomo", "meta", "sing-box", "v2ray", "nekobox"})) {
        nic.kind = NicKind::Other;
        nic.tag = "Proxy / TUN Adapter";
        return;
    }
    if (contains_any(combined, {"wsl", "hyper-v", "vethernet", "docker", "vmware", "virtualbox", "vbox", "loopback", "bluetooth"})) {
        nic.kind = NicKind::Other;
        nic.tag = "Local Virtual Adapter";
        return;
    }
    bool is_private = (a == 192 && b == 168) || (a == 10) || (a == 172 && b >= 16 && b <= 31);
    if (is_private) {
        nic.kind = NicKind::PhysicalLan;
        if (contains_any(combined, {"wi-fi", "wifi", "wlan", "wireless"})) {
            nic.tag = "Wi-Fi LAN";
        } else {
            nic.tag = "Ethernet / LAN";
        }
        return;
    }
    nic.kind = NicKind::Other;
    nic.tag = "Network";
}

} // namespace

std::vector<NetworkInterface> list_ipv4_interfaces() {
    std::vector<NetworkInterface> list;

#ifdef _WIN32
    ULONG buf_len = 16384;
    std::vector<uint8_t> buffer(buf_len);
    ULONG ret = ERROR_BUFFER_OVERFLOW;
    for (int attempt = 0; attempt < 3; ++attempt) {
        ret = GetAdaptersAddresses(
            AF_INET,
            GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST,
            nullptr,
            reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buffer.data()),
            &buf_len
        );
        if (ret == ERROR_BUFFER_OVERFLOW) {
            buffer.resize(buf_len);
            continue;
        }
        break;
    }
    if (ret != NO_ERROR) {
        return list;
    }

    for (auto* adapter = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buffer.data());
         adapter != nullptr;
         adapter = adapter->Next) {
        if (adapter->OperStatus != IfOperStatusUp) continue;
        if (adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;

        std::string friendly = wide_to_utf8(adapter->FriendlyName);
        std::string desc = wide_to_utf8(adapter->Description);

        for (auto* ua = adapter->FirstUnicastAddress; ua != nullptr; ua = ua->Next) {
            if (!ua->Address.lpSockaddr || ua->Address.lpSockaddr->sa_family != AF_INET) continue;
            auto* sin = reinterpret_cast<sockaddr_in*>(ua->Address.lpSockaddr);
            uint32_t ip_ho = ntohl(sin->sin_addr.s_addr);
            uint8_t first_octet = static_cast<uint8_t>((ip_ho >> 24) & 0xFF);
            if (first_octet == 127 || (first_octet == 169 && ((ip_ho >> 16) & 0xFF) == 254)) {
                continue;
            }

            char ip_buf[INET_ADDRSTRLEN]{};
            inet_ntop(AF_INET, &sin->sin_addr, ip_buf, sizeof(ip_buf));

            uint8_t prefix = ua->OnLinkPrefixLength;
            uint32_t mask = (prefix == 0) ? 0U : (prefix >= 32 ? 0xFFFFFFFFU : (~0U << (32 - prefix)));
            uint32_t bcast_ho = (ip_ho & mask) | (~mask);
            in_addr bcast_addr{};
            bcast_addr.s_addr = htonl(bcast_ho);
            char bcast_buf[INET_ADDRSTRLEN]{};
            inet_ntop(AF_INET, &bcast_addr, bcast_buf, sizeof(bcast_buf));

            NetworkInterface nic;
            nic.name = friendly;
            nic.description = desc;
            nic.ip = ip_buf;
            nic.broadcast = bcast_buf;
            classify_nic(nic, ip_ho);
            list.push_back(std::move(nic));
        }
    }
#else
    struct ifaddrs* ifaddr = nullptr;
    if (getifaddrs(&ifaddr) != 0) {
        return list;
    }
    for (struct ifaddrs* ifa = ifaddr; ifa != nullptr; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) continue;
        if (!(ifa->ifa_flags & IFF_UP) || (ifa->ifa_flags & IFF_LOOPBACK)) continue;

        auto* sin = reinterpret_cast<sockaddr_in*>(ifa->ifa_addr);
        uint32_t ip_ho = ntohl(sin->sin_addr.s_addr);
        uint8_t first_octet = static_cast<uint8_t>((ip_ho >> 24) & 0xFF);
        if (first_octet == 127 || (first_octet == 169 && ((ip_ho >> 16) & 0xFF) == 254)) {
            continue;
        }

        char ip_buf[INET_ADDRSTRLEN]{};
        inet_ntop(AF_INET, &sin->sin_addr, ip_buf, sizeof(ip_buf));

        std::string bcast_str = "255.255.255.255";
        if (ifa->ifa_broadaddr && ifa->ifa_broadaddr->sa_family == AF_INET) {
            auto* bsin = reinterpret_cast<sockaddr_in*>(ifa->ifa_broadaddr);
            char bbuf[INET_ADDRSTRLEN]{};
            if (inet_ntop(AF_INET, &bsin->sin_addr, bbuf, sizeof(bbuf))) {
                bcast_str = bbuf;
            }
        }

        NetworkInterface nic;
        nic.name = ifa->ifa_name ? ifa->ifa_name : "";
        nic.description = nic.name;
        nic.ip = ip_buf;
        nic.broadcast = bcast_str;
        classify_nic(nic, ip_ho);
        list.push_back(std::move(nic));
    }
    freeifaddrs(ifaddr);
#endif

    // Sort: PhysicalLan first, then VirtualLan, then Other
    std::stable_sort(list.begin(), list.end(), [](const NetworkInterface& a, const NetworkInterface& b) {
        return static_cast<int>(a.kind) < static_cast<int>(b.kind);
    });
    return list;
}

std::string get_local_hostname() {
    char buf[256]{};
#ifdef _WIN32
    DWORD sz = sizeof(buf);
    if (GetComputerNameA(buf, &sz)) {
        return std::string(buf, sz);
    }
#else
    if (gethostname(buf, sizeof(buf) - 1) == 0) {
        return std::string(buf);
    }
#endif
    return "LAN-Drop-Host";
}

std::string nic_kind_to_string(NicKind kind) {
    switch (kind) {
        case NicKind::PhysicalLan: return "physical_lan";
        case NicKind::VirtualLan: return "virtual_lan";
        case NicKind::Other: return "other";
    }
    return "other";
}

} // namespace landrop
