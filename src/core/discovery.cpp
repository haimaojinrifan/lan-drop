#include "core/discovery.hpp"
#include "common/net_utils.hpp"

#include <chrono>
#include <cstring>
#include <nlohmann/json.hpp>
#include <unordered_set>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
using socket_t = SOCKET;
#define CLOSESOCK closesocket
#define INVALID_SOCK INVALID_SOCKET
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
using socket_t = int;
#define CLOSESOCK close
#define INVALID_SOCK (-1)
#endif

namespace landrop {

using json = nlohmann::json;

namespace {

constexpr const char* kProbeMagic = "LANDROP_DISCOVER_V1";

void ensure_winsock_init() {
#ifdef _WIN32
    static const bool initialized = []() {
        WSADATA wsa{};
        return WSAStartup(MAKEWORD(2, 2), &wsa) == 0;
    }();
    (void)initialized;
#endif
}

} // namespace

DiscoveryResponder::DiscoveryResponder(uint16_t http_port, bool auth_required, uint16_t udp_port)
    : http_port_(http_port), auth_required_(auth_required), udp_port_(udp_port) {}

DiscoveryResponder::~DiscoveryResponder() {
    stop();
}

bool DiscoveryResponder::start() {
    if (running_.exchange(true)) return true;
    worker_ = std::thread(&DiscoveryResponder::run_loop, this);
    return true;
}

void DiscoveryResponder::stop() {
    if (!running_.exchange(false)) return;
    if (worker_.joinable()) {
        worker_.join();
    }
}

void DiscoveryResponder::run_loop() {
    ensure_winsock_init();
    socket_t sock = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock == INVALID_SOCK) return;

    int reuse = 1;
    ::setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse), sizeof(reuse));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(udp_port_);

    if (::bind(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        CLOSESOCK(sock);
        return;
    }

    std::string hostname = get_local_hostname();
    json reply;
    reply["magic"] = "LANDROP_HERE_V1";
    reply["hostname"] = hostname;
    reply["http_port"] = http_port_;
    reply["auth_required"] = auth_required_;
    std::string reply_str = reply.dump();

    while (running_.load()) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(sock, &rfds);
        timeval tv{};
        tv.tv_sec = 0;
        tv.tv_usec = 250000;

        int ready = ::select(static_cast<int>(sock) + 1, &rfds, nullptr, nullptr, &tv);
        if (ready <= 0) continue;

        char buf[512]{};
        sockaddr_in from{};
        socklen_t from_len = sizeof(from);
        int n = ::recvfrom(sock, buf, sizeof(buf) - 1, 0, reinterpret_cast<sockaddr*>(&from), &from_len);
        if (n <= 0) continue;

        std::string msg(buf, static_cast<std::size_t>(n));
        if (msg == kProbeMagic) {
            ::sendto(
                sock,
                reply_str.data(),
                static_cast<int>(reply_str.size()),
                0,
                reinterpret_cast<sockaddr*>(&from),
                from_len
            );
        }
    }

    CLOSESOCK(sock);
}

std::vector<DiscoveredPeer> discover_lan_peers(int timeout_ms, uint16_t udp_port) {
    ensure_winsock_init();
    std::vector<DiscoveredPeer> peers;

    socket_t sock = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock == INVALID_SOCK) return peers;

    int bcast = 1;
    ::setsockopt(sock, SOL_SOCKET, SO_BROADCAST, reinterpret_cast<const char*>(&bcast), sizeof(bcast));

    sockaddr_in bind_addr{};
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_addr.s_addr = INADDR_ANY;
    bind_addr.sin_port = 0;
    ::bind(sock, reinterpret_cast<sockaddr*>(&bind_addr), sizeof(bind_addr));

    // Send probes to global broadcast and each NIC's subnet broadcast
    std::unordered_set<std::string> targets;
    targets.insert("255.255.255.255");
    for (const auto& nic : list_ipv4_interfaces()) {
        if (!nic.broadcast.empty()) {
            targets.insert(nic.broadcast);
        }
    }

    for (const auto& target_ip : targets) {
        sockaddr_in dst{};
        dst.sin_family = AF_INET;
        dst.sin_port = htons(udp_port);
        if (::inet_pton(AF_INET, target_ip.c_str(), &dst.sin_addr) == 1) {
            ::sendto(
                sock,
                kProbeMagic,
                static_cast<int>(std::strlen(kProbeMagic)),
                0,
                reinterpret_cast<sockaddr*>(&dst),
                sizeof(dst)
            );
        }
    }

    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    std::unordered_set<std::string> seen;

    while (true) {
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) break;
        auto rem_ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();

        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(sock, &rfds);
        timeval tv{};
        tv.tv_sec = static_cast<long>(rem_ms / 1000);
        tv.tv_usec = static_cast<long>((rem_ms % 1000) * 1000);

        int ready = ::select(static_cast<int>(sock) + 1, &rfds, nullptr, nullptr, &tv);
        if (ready <= 0) break;

        char buf[1024]{};
        sockaddr_in from{};
        socklen_t from_len = sizeof(from);
        int n = ::recvfrom(sock, buf, sizeof(buf) - 1, 0, reinterpret_cast<sockaddr*>(&from), &from_len);
        if (n <= 0) continue;

        char ip_buf[INET_ADDRSTRLEN]{};
        ::inet_ntop(AF_INET, &from.sin_addr, ip_buf, sizeof(ip_buf));
        std::string ip_str = ip_buf;

        try {
            json j = json::parse(std::string(buf, static_cast<std::size_t>(n)));
            if (j.value("magic", "") != "LANDROP_HERE_V1") continue;
            uint16_t port = j.value("http_port", uint16_t{8080});
            std::string key = ip_str + ":" + std::to_string(port);
            if (!seen.insert(key).second) continue;

            DiscoveredPeer peer;
            peer.ip = ip_str;
            peer.http_port = port;
            peer.hostname = j.value("hostname", "LAN-Drop-Host");
            peer.auth_required = j.value("auth_required", true);
            peers.push_back(std::move(peer));
        } catch (...) {
            // Ignore non-JSON packets
        }
    }

    CLOSESOCK(sock);
    return peers;
}

} // namespace landrop
