#pragma once
#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace landrop {

struct UploadSessionInfo {
    std::string upload_id;
    std::string fingerprint;
    std::string relative_path;
    uint64_t file_size = 0;
    int64_t mtime_ms = 0;
    uint32_t chunk_size = 4 * 1024 * 1024;
    uint32_t total_chunks = 0;
    bool overwrite = false;
    int64_t created_at_ms = 0;
    int64_t updated_at_ms = 0;
    std::vector<uint32_t> received_chunks;
    uint64_t received_bytes = 0;
};

struct UploadStoreConfig {
    std::filesystem::path inbox_dir;
    uint32_t default_chunk_size = 4 * 1024 * 1024;
    int ttl_days = 7;
    uint64_t disk_reserve_bytes = 256ULL * 1024ULL * 1024ULL;
};

enum class UploadErrorCode {
    Ok,
    BadRequest,
    NotFound,
    ChecksumMismatch,
    InsufficientStorage,
    Conflict,
    InternalError
};

class UploadStore {
public:
    explicit UploadStore(UploadStoreConfig cfg);

    // Loads existing non-expired .meta.json sessions and cleans expired leftovers.
    void load_and_cleanup();
    std::size_t cleanup_expired();

    UploadErrorCode init_upload(
        const std::string& raw_relative_path,
        uint64_t file_size,
        int64_t mtime_ms,
        const std::string& fingerprint,
        uint32_t requested_chunk_size,
        bool overwrite,
        UploadSessionInfo& out_info,
        bool& out_resumed,
        std::string& err
    );

    UploadErrorCode write_chunk(
        const std::string& upload_id,
        uint32_t chunk_index,
        const uint8_t* data,
        std::size_t len,
        const std::string& expected_crc32_hex,
        std::string& err
    );

    UploadErrorCode get_session(
        const std::string& upload_id,
        UploadSessionInfo& out_info,
        std::string& err
    );

    UploadErrorCode complete_upload(
        const std::string& upload_id,
        std::string& out_saved_relative_path,
        std::filesystem::path& out_saved_abs_path,
        std::string& err
    );

    UploadErrorCode delete_session(const std::string& upload_id, std::string& err);
    std::vector<UploadSessionInfo> list_sessions();

    const std::filesystem::path& inbox_dir() const { return cfg_.inbox_dir; }
    std::filesystem::path temp_dir() const { return cfg_.inbox_dir / ".landrop_tmp"; }

private:
    struct InternalSession {
        std::string upload_id;
        std::string fingerprint;
        std::string relative_path;
        uint64_t file_size = 0;
        int64_t mtime_ms = 0;
        uint32_t chunk_size = 4 * 1024 * 1024;
        uint32_t total_chunks = 0;
        bool overwrite = false;
        int64_t created_at_ms = 0;
        int64_t updated_at_ms = 0;
        std::vector<uint8_t> bitmap;
        std::shared_ptr<std::mutex> io_mu = std::make_shared<std::mutex>();
    };

    std::filesystem::path part_path(const std::string& upload_id) const;
    std::filesystem::path meta_path(const std::string& upload_id) const;
    static uint64_t expected_chunk_length(const InternalSession& s, uint32_t idx);
    static UploadSessionInfo to_public_info(const InternalSession& s);
    bool persist_meta(const InternalSession& s, std::string& err) const;

    UploadStoreConfig cfg_;
    std::mutex mu_;
    std::unordered_map<std::string, std::shared_ptr<InternalSession>> sessions_;
    std::unordered_map<std::string, std::string> fingerprint_to_id_;
};

} // namespace landrop
