#pragma once
#include <cstdint>
#include <filesystem>
#include <string>

namespace landrop {

struct PullOptions {
    std::string server_url;
    std::string scope = "shares"; // "shares" or "inbox"
    std::string remote_path;      // empty = all files in scope
    std::filesystem::path out_dir = "./downloads";
    std::string pin;
    std::string token;
    bool overwrite = false;
    bool quiet = false;
    // Testing hook: stop streaming after receiving N bytes (0 = unlimited)
    uint64_t stop_after_bytes = 0;
};

struct PullResult {
    bool ok = false;
    std::size_t files_downloaded = 0;
    uint64_t bytes_transferred = 0;
    bool any_resumed = false;
    std::filesystem::path last_saved_file;
    std::string error;
};

PullResult run_cli_pull(const PullOptions& opts);

} // namespace landrop
