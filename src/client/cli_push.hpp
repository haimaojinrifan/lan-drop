#pragma once
#include <cstdint>
#include <filesystem>
#include <string>

namespace landrop {

struct PushOptions {
    std::string server_url;
    std::filesystem::path local_path;
    std::string pin;
    std::string token;
    int concurrency = 4;
    uint32_t chunk_size = 4 * 1024 * 1024;
    bool overwrite = false;
    bool quiet = false;
    // Optional testing hook: stop after uploading N chunks without completing (-1 = unlimited)
    int max_chunks_to_send = -1;
};

struct PushResult {
    bool ok = false;
    std::size_t files_uploaded = 0;
    uint64_t bytes_transferred = 0;
    bool any_resumed = false;
    std::string last_saved_path;
    std::string error;
};

// Parses "http://host:port" or "host:port" into scheme_host_port ("http://host:port") and base path.
bool parse_server_url(const std::string& raw_url, std::string& out_host_port, std::string& out_path);

PushResult run_cli_push(const PushOptions& opts);

} // namespace landrop
