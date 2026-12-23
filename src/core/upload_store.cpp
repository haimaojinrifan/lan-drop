#include "core/upload_store.hpp"
#include "common/fs_utils.hpp"
#include "common/hash.hpp"

#include <algorithm>
#include <nlohmann/json.hpp>

namespace landrop {

using json = nlohmann::json;

namespace {

constexpr uint32_t kMinChunkSize = 64U * 1024U;        // 64 KiB
constexpr uint32_t kMaxChunkSize = 32U * 1024U * 1024U; // 32 MiB

std::string to_lower_hex(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'F') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

} // namespace

UploadStore::UploadStore(UploadStoreConfig cfg) : cfg_(std::move(cfg)) {
    std::error_code ec;
    std::filesystem::create_directories(cfg_.inbox_dir, ec);
    std::filesystem::create_directories(temp_dir(), ec);
}

std::filesystem::path UploadStore::part_path(const std::string& upload_id) const {
    return temp_dir() / path_from_utf8(upload_id + ".part");
}

std::filesystem::path UploadStore::meta_path(const std::string& upload_id) const {
    return temp_dir() / path_from_utf8(upload_id + ".meta.json");
}

uint64_t UploadStore::expected_chunk_length(const InternalSession& s, uint32_t idx) {
    uint64_t offset = static_cast<uint64_t>(idx) * static_cast<uint64_t>(s.chunk_size);
    if (offset >= s.file_size) return 0;
    return std::min<uint64_t>(s.chunk_size, s.file_size - offset);
}

UploadSessionInfo UploadStore::to_public_info(const InternalSession& s) {
    UploadSessionInfo info;
    info.upload_id = s.upload_id;
    info.fingerprint = s.fingerprint;
    info.relative_path = s.relative_path;
    info.file_size = s.file_size;
    info.mtime_ms = s.mtime_ms;
    info.chunk_size = s.chunk_size;
    info.total_chunks = s.total_chunks;
    info.overwrite = s.overwrite;
    info.created_at_ms = s.created_at_ms;
    info.updated_at_ms = s.updated_at_ms;

    uint64_t rx_bytes = 0;
    info.received_chunks.reserve(s.total_chunks);
    for (uint32_t i = 0; i < s.total_chunks && i < s.bitmap.size(); ++i) {
        if (s.bitmap[i]) {
            info.received_chunks.push_back(i);
            rx_bytes += expected_chunk_length(s, i);
        }
    }
    info.received_bytes = rx_bytes;
    return info;
}

bool UploadStore::persist_meta(const InternalSession& s, std::string& err) const {
    json j;
    j["upload_id"] = s.upload_id;
    j["fingerprint"] = s.fingerprint;
    j["relative_path"] = s.relative_path;
    j["file_size"] = s.file_size;
    j["mtime_ms"] = s.mtime_ms;
    j["chunk_size"] = s.chunk_size;
    j["total_chunks"] = s.total_chunks;
    j["overwrite"] = s.overwrite;
    j["created_at_ms"] = s.created_at_ms;
    j["updated_at_ms"] = s.updated_at_ms;

    std::vector<uint32_t> rx;
    rx.reserve(s.bitmap.size());
    for (uint32_t i = 0; i < s.total_chunks && i < s.bitmap.size(); ++i) {
        if (s.bitmap[i]) rx.push_back(i);
    }
    j["received_chunks"] = rx;

    return atomic_write_text(meta_path(s.upload_id), j.dump(), err);
}

void UploadStore::load_and_cleanup() {
    std::lock_guard<std::mutex> lock(mu_);
    sessions_.clear();
    fingerprint_to_id_.clear();

    std::error_code ec;
    auto tdir = temp_dir();
    if (!std::filesystem::exists(tdir, ec)) {
        std::filesystem::create_directories(tdir, ec);
        return;
    }

    int64_t now = now_epoch_ms();
    int64_t ttl_ms = static_cast<int64_t>(cfg_.ttl_days) * 24LL * 3600LL * 1000LL;

    for (const auto& entry : std::filesystem::directory_iterator(tdir, ec)) {
        if (!entry.is_regular_file(ec)) continue;
        std::string fname = path_to_utf8(entry.path().filename());
        const std::string suffix = ".meta.json";
        if (fname.size() <= suffix.size() ||
            fname.compare(fname.size() - suffix.size(), suffix.size(), suffix) != 0) {
            continue;
        }

        std::string raw;
        std::string err;
        if (!read_all_text(entry.path(), raw, err)) {
            continue;
        }

        try {
            json j = json::parse(raw);
            auto s = std::make_shared<InternalSession>();
            s->upload_id = j.at("upload_id").get<std::string>();
            s->fingerprint = j.at("fingerprint").get<std::string>();
            s->relative_path = j.at("relative_path").get<std::string>();
            s->file_size = j.at("file_size").get<uint64_t>();
            s->mtime_ms = j.value("mtime_ms", int64_t{0});
            s->chunk_size = j.at("chunk_size").get<uint32_t>();
            s->total_chunks = j.at("total_chunks").get<uint32_t>();
            s->overwrite = j.value("overwrite", false);
            s->created_at_ms = j.value("created_at_ms", now);
            s->updated_at_ms = j.value("updated_at_ms", now);

            bool expired = (ttl_ms > 0) && ((now - s->updated_at_ms) > ttl_ms);
            bool part_exists = std::filesystem::exists(part_path(s->upload_id), ec);
            if (expired || !part_exists || !sanitize_relative_path(s->relative_path).has_value()) {
                std::filesystem::remove(entry.path(), ec);
                std::filesystem::remove(part_path(s->upload_id), ec);
                continue;
            }

            s->bitmap.assign(s->total_chunks, 0);
            if (j.contains("received_chunks") && j["received_chunks"].is_array()) {
                for (uint32_t idx : j["received_chunks"].get<std::vector<uint32_t>>()) {
                    if (idx < s->total_chunks) s->bitmap[idx] = 1;
                }
            }

            sessions_[s->upload_id] = s;
            if (!s->fingerprint.empty()) {
                fingerprint_to_id_[s->fingerprint] = s->upload_id;
            }
        } catch (...) {
            // Ignore malformed metadata file
        }
    }
}

std::size_t UploadStore::cleanup_expired() {
    std::lock_guard<std::mutex> lock(mu_);
    int64_t now = now_epoch_ms();
    int64_t ttl_ms = static_cast<int64_t>(cfg_.ttl_days) * 24LL * 3600LL * 1000LL;
    if (ttl_ms <= 0) return 0;

    std::size_t removed = 0;
    std::error_code ec;
    for (auto it = sessions_.begin(); it != sessions_.end();) {
        auto& s = it->second;
        if ((now - s->updated_at_ms) > ttl_ms) {
            std::filesystem::remove(meta_path(s->upload_id), ec);
            std::filesystem::remove(part_path(s->upload_id), ec);
            auto fit = fingerprint_to_id_.find(s->fingerprint);
            if (fit != fingerprint_to_id_.end() && fit->second == s->upload_id) {
                fingerprint_to_id_.erase(fit);
            }
            it = sessions_.erase(it);
            ++removed;
        } else {
            ++it;
        }
    }
    return removed;
}

UploadErrorCode UploadStore::init_upload(
    const std::string& raw_relative_path,
    uint64_t file_size,
    int64_t mtime_ms,
    const std::string& fingerprint,
    uint32_t requested_chunk_size,
    bool overwrite,
    UploadSessionInfo& out_info,
    bool& out_resumed,
    std::string& err
) {
    out_resumed = false;
    auto sanitized = sanitize_relative_path(raw_relative_path);
    if (!sanitized.has_value()) {
        err = "Invalid or unsafe relative_path";
        return UploadErrorCode::BadRequest;
    }

    uint32_t chunk_size = requested_chunk_size == 0 ? cfg_.default_chunk_size : requested_chunk_size;
    chunk_size = std::clamp(chunk_size, kMinChunkSize, kMaxChunkSize);

    std::lock_guard<std::mutex> lock(mu_);

    // Attempt resume by fingerprint
    if (!fingerprint.empty()) {
        auto fit = fingerprint_to_id_.find(fingerprint);
        if (fit != fingerprint_to_id_.end()) {
            auto sit = sessions_.find(fit->second);
            std::error_code ec;
            if (sit != sessions_.end() &&
                sit->second->file_size == file_size &&
                sit->second->relative_path == *sanitized &&
                std::filesystem::exists(part_path(sit->second->upload_id), ec)) {
                sit->second->overwrite = overwrite;
                sit->second->updated_at_ms = now_epoch_ms();
                std::string perr;
                persist_meta(*sit->second, perr);
                out_info = to_public_info(*sit->second);
                out_resumed = true;
                return UploadErrorCode::Ok;
            }
        }
    }

    // Disk space guard
    uint64_t avail = available_disk_space(cfg_.inbox_dir);
    if (avail != UINT64_MAX && avail < file_size + cfg_.disk_reserve_bytes) {
        err = "Insufficient disk space on target volume (available: " + format_bytes(avail) +
              ", required: " + format_bytes(file_size + cfg_.disk_reserve_bytes) + ")";
        return UploadErrorCode::InsufficientStorage;
    }

    auto s = std::make_shared<InternalSession>();
    s->upload_id = random_hex(12);
    s->fingerprint = fingerprint;
    s->relative_path = *sanitized;
    s->file_size = file_size;
    s->mtime_ms = mtime_ms;
    s->chunk_size = chunk_size;
    s->total_chunks = (file_size == 0)
        ? 0U
        : static_cast<uint32_t>((file_size + chunk_size - 1ULL) / chunk_size);
    s->overwrite = overwrite;
    s->created_at_ms = now_epoch_ms();
    s->updated_at_ms = s->created_at_ms;
    s->bitmap.assign(s->total_chunks, 0);

    // Create empty .part placeholder so session is valid on disk immediately
    if (!ensure_file_size(part_path(s->upload_id), 0, err)) {
        return UploadErrorCode::InternalError;
    }
    if (!persist_meta(*s, err)) {
        std::error_code ec;
        std::filesystem::remove(part_path(s->upload_id), ec);
        return UploadErrorCode::InternalError;
    }

    sessions_[s->upload_id] = s;
    if (!s->fingerprint.empty()) {
        fingerprint_to_id_[s->fingerprint] = s->upload_id;
    }

    out_info = to_public_info(*s);
    out_resumed = false;
    return UploadErrorCode::Ok;
}

UploadErrorCode UploadStore::write_chunk(
    const std::string& upload_id,
    uint32_t chunk_index,
    const uint8_t* data,
    std::size_t len,
    const std::string& expected_crc32_hex,
    std::string& err
) {
    std::shared_ptr<InternalSession> s;
    {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = sessions_.find(upload_id);
        if (it == sessions_.end()) {
            err = "Upload session not found";
            return UploadErrorCode::NotFound;
        }
        s = it->second;
    }

    if (chunk_index >= s->total_chunks) {
        err = "chunk_index out of range";
        return UploadErrorCode::BadRequest;
    }

    uint64_t expected_len = expected_chunk_length(*s, chunk_index);
    if (len != expected_len) {
        err = "Chunk length mismatch: expected " + std::to_string(expected_len) +
              ", got " + std::to_string(len);
        return UploadErrorCode::BadRequest;
    }

    if (!expected_crc32_hex.empty()) {
        std::string actual_crc = crc32_to_hex(crc32_compute(data, len));
        if (actual_crc != to_lower_hex(expected_crc32_hex)) {
            err = "Chunk CRC32 mismatch: expected " + expected_crc32_hex + ", got " + actual_crc;
            return UploadErrorCode::ChecksumMismatch;
        }
    }

    uint64_t offset = static_cast<uint64_t>(chunk_index) * static_cast<uint64_t>(s->chunk_size);
    if (!write_file_at(part_path(s->upload_id), offset, data, len, err)) {
        return UploadErrorCode::InternalError;
    }

    std::lock_guard<std::mutex> slock(*s->io_mu);
    s->bitmap[chunk_index] = 1;
    s->updated_at_ms = now_epoch_ms();
    if (!persist_meta(*s, err)) {
        return UploadErrorCode::InternalError;
    }
    return UploadErrorCode::Ok;
}

UploadErrorCode UploadStore::get_session(
    const std::string& upload_id,
    UploadSessionInfo& out_info,
    std::string& err
) {
    std::shared_ptr<InternalSession> s;
    {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = sessions_.find(upload_id);
        if (it == sessions_.end()) {
            err = "Upload session not found";
            return UploadErrorCode::NotFound;
        }
        s = it->second;
    }
    std::lock_guard<std::mutex> slock(*s->io_mu);
    out_info = to_public_info(*s);
    return UploadErrorCode::Ok;
}

UploadErrorCode UploadStore::complete_upload(
    const std::string& upload_id,
    std::string& out_saved_relative_path,
    std::filesystem::path& out_saved_abs_path,
    std::string& err
) {
    std::shared_ptr<InternalSession> s;
    {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = sessions_.find(upload_id);
        if (it == sessions_.end()) {
            err = "Upload session not found";
            return UploadErrorCode::NotFound;
        }
        s = it->second;
    }

    std::lock_guard<std::mutex> slock(*s->io_mu);
    for (uint32_t i = 0; i < s->total_chunks; ++i) {
        if (!s->bitmap[i]) {
            err = "Upload incomplete: missing chunk " + std::to_string(i);
            return UploadErrorCode::Conflict;
        }
    }

    auto ppath = part_path(s->upload_id);
    if (!ensure_file_size(ppath, s->file_size, err)) {
        return UploadErrorCode::InternalError;
    }

    std::filesystem::path target_raw = join_safe_relative(cfg_.inbox_dir, s->relative_path);
    std::filesystem::path final_path = resolve_conflict_path(target_raw, s->overwrite);

    if (!atomic_move_file(ppath, final_path, err)) {
        return UploadErrorCode::InternalError;
    }

    std::error_code ec;
    std::filesystem::remove(meta_path(s->upload_id), ec);

    {
        std::lock_guard<std::mutex> lock(mu_);
        sessions_.erase(upload_id);
        auto fit = fingerprint_to_id_.find(s->fingerprint);
        if (fit != fingerprint_to_id_.end() && fit->second == upload_id) {
            fingerprint_to_id_.erase(fit);
        }
    }

    auto rel = std::filesystem::relative(final_path, cfg_.inbox_dir, ec);
    out_saved_relative_path = ec ? s->relative_path : path_to_utf8(rel);
    for (char& ch : out_saved_relative_path) {
        if (ch == '\\') ch = '/';
    }
    out_saved_abs_path = final_path;
    return UploadErrorCode::Ok;
}

UploadErrorCode UploadStore::delete_session(const std::string& upload_id, std::string& err) {
    std::shared_ptr<InternalSession> s;
    {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = sessions_.find(upload_id);
        if (it == sessions_.end()) {
            err = "Upload session not found";
            return UploadErrorCode::NotFound;
        }
        s = it->second;
        sessions_.erase(it);
        auto fit = fingerprint_to_id_.find(s->fingerprint);
        if (fit != fingerprint_to_id_.end() && fit->second == upload_id) {
            fingerprint_to_id_.erase(fit);
        }
    }

    std::lock_guard<std::mutex> slock(*s->io_mu);
    std::error_code ec;
    std::filesystem::remove(part_path(upload_id), ec);
    std::filesystem::remove(meta_path(upload_id), ec);
    return UploadErrorCode::Ok;
}

std::vector<UploadSessionInfo> UploadStore::list_sessions() {
    std::vector<std::shared_ptr<InternalSession>> snapshot;
    {
        std::lock_guard<std::mutex> lock(mu_);
        snapshot.reserve(sessions_.size());
        for (const auto& kv : sessions_) {
            snapshot.push_back(kv.second);
        }
    }

    std::vector<UploadSessionInfo> out;
    out.reserve(snapshot.size());
    for (const auto& s : snapshot) {
        std::lock_guard<std::mutex> slock(*s->io_mu);
        out.push_back(to_public_info(*s));
    }
    std::sort(out.begin(), out.end(), [](const UploadSessionInfo& a, const UploadSessionInfo& b) {
        return a.updated_at_ms > b.updated_at_ms;
    });
    return out;
}

} // namespace landrop
