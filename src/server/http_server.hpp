#pragma once
#include "core/auth_manager.hpp"
#include "core/discovery.hpp"
#include "core/share_index.hpp"
#include "core/upload_store.hpp"

#include <atomic>
#include <cstdint>
#include <memory>
#include <string>
#include <thread>

namespace httplib {
class Server;
}

namespace landrop {

struct ServerConfig {
    std::string bind_host = "0.0.0.0";
    uint16_t port = 8080; // 0 = bind to ephemeral port
    bool enable_discovery = true;
    uint16_t discovery_port = kDefaultDiscoveryPort;
};

class HttpServer {
public:
    HttpServer(
        ServerConfig cfg,
        AuthManager& auth,
        UploadStore& upload_store,
        ShareIndex& share_index
    );
    ~HttpServer();

    // Starts server in background thread; returns bound port (>0) on success, 0 on failure.
    uint16_t start_async();

    // Runs blocking until stop() is called.
    bool run_blocking();

    void stop();
    uint16_t bound_port() const { return bound_port_.load(); }

private:
    void register_routes();

    ServerConfig cfg_;
    AuthManager& auth_;
    UploadStore& upload_store_;
    ShareIndex& share_index_;

    std::unique_ptr<httplib::Server> server_;
    std::unique_ptr<DiscoveryResponder> discovery_;
    std::atomic<uint16_t> bound_port_{0};
    std::atomic<bool> running_{false};
    std::thread server_thread_;
};

} // namespace landrop
