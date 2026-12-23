#pragma once
#include <cstdint>
#include <filesystem>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace landrop {

struct ShareEntry {
    std::string name;
    std::string rel_path;
    bool is_dir = false;
    uint64_t size = 0;
    int64_t mtime_ms = 0;
};

struct ShareFileInfo {
    std::filesystem::path abs_path;
    std::string filename;
    uint64_t size = 0;
    int64_t mtime_ms = 0;
    std::string etag;
};

class ShareIndex {
public:
    explicit ShareIndex(std::filesystem::path inbox_dir);

    // Adds a file or directory to the "shares" scope.
    bool add_share_path(const std::filesystem::path& path, std::string& out_mount_name, std::string& err);

    // Lists entries inside scope ("shares" or "inbox") at rel_path (empty = root).
    bool list_entries(
        const std::string& scope,
        const std::string& raw_rel_path,
        std::vector<ShareEntry>& out_entries,
        std::string& err
    ) const;

    // Resolves a regular file for Range download.
    std::optional<ShareFileInfo> resolve_file(
        const std::string& scope,
        const std::string& raw_rel_path
    ) const;

    // Recursively enumerates all files under a given scope & path (used by CLI pull).
    bool list_files_recursive(
        const std::string& scope,
        const std::string& raw_rel_path,
        std::vector<ShareEntry>& out_files,
        std::string& err
    ) const;

private:
    struct Mount {
        std::string name;
        std::filesystem::path abs_path;
        bool is_dir = false;
    };

    std::optional<std::filesystem::path> resolve_abs_path(
        const std::string& scope,
        const std::string& raw_rel_path
    ) const;

    std::filesystem::path inbox_dir_;
    mutable std::mutex mu_;
    std::vector<Mount> mounts_;
};

} // namespace landrop
