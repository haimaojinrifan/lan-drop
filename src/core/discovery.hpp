#pragma once
#include <atomic>
#include <cstdint>
#include <string>
#include <thread>
#include <vector>

namespace landrop {

constexpr uint16_t kDefaultDiscoveryPort = 45889;

struct DiscoveredPeer {
    std::string ip;
    uint16_t http_port = 8080;
    std::string hostname;
    bool auth_required = true;
};

class DiscoveryResponder {
public:
    DiscoveryResponder(uint16_t http_port, bool auth_required, uint16_t udp_port = kDefaultDiscoveryPort);
    ~DiscoveryResponder();

    bool start();
    void stop();

private:
    void run_loop();

    uint16_t http_port_;
    bool auth_required_;
    uint16_t udp_port_;
    std::atomic<bool> running_{false};
    std::thread worker_;
};

std::vector<DiscoveredPeer> discover_lan_peers(
    int timeout_ms = 1500,
    uint16_t udp_port = kDefaultDiscoveryPort
);

} // namespace landrop
