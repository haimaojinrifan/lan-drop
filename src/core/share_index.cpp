#include "core/share_index.hpp"
#include "common/fs_utils.hpp"

#include <algorithm>
#include <unordered_set>

namespace landrop {

ShareIndex::ShareIndex(std::filesystem::path inbox_dir)
    : inbox_dir_(std::move(inbox_dir)) {}

bool ShareIndex::add_share_path(
    const std::filesystem::path& path,
    std::string& out_mount_name,
    std::string& err
) {
    std::error_code ec;
    auto abs_p = std::filesystem::weakly_canonical(path, ec);
    if (ec || !std::filesystem::exists(abs_p, ec)) {
        err = "Share path does not exist: " + path_to_utf8(path);
        return false;
    }

    bool is_dir = std::filesystem::is_directory(abs_p, ec);
    if (!is_dir && !std::filesystem::is_regular_file(abs_p, ec)) {
        err = "Share path must be a regular file or directory: " + path_to_utf8(abs_p);
        return false;
    }

    std::string base = path_to_utf8(abs_p.filename());
    if (base.empty()) base = "shared";

    std::lock_guard<std::mutex> lock(mu_);
    std::unordered_set<std::string> used;
    for (const auto& m : mounts_) used.insert(m.name);

    std::string candidate = base;
    int idx = 2;
    while (used.count(candidate) > 0) {
        candidate = base + " (" + std::to_string(idx++) + ")";
    }

    mounts_.push_back(Mount{candidate, abs_p, is_dir});
    out_mount_name = candidate;
    return true;
}

std::optional<std::filesystem::path> ShareIndex::resolve_abs_path(
    const std::string& scope,
    const std::string& raw_rel_path
) const {
    std::error_code ec;
    if (scope == "inbox") {
        if (raw_rel_path.empty()) return inbox_dir_;
        auto sanitized = sanitize_relative_path(raw_rel_path);
        if (!sanitized.has_value()) return std::nullopt;
        // Hide internal temp directory
        if (*sanitized == ".landrop_tmp" || sanitized->rfind(".landrop_tmp/", 0) == 0) {
            return std::nullopt;
        }
        auto full = join_safe_relative(inbox_dir_, *sanitized);
        auto canon_root = std::filesystem::weakly_canonical(inbox_dir_, ec);
        auto canon_full = std::filesystem::weakly_canonical(full, ec);
        if (ec) return std::nullopt;
        std::string rstr = path_to_utf8(canon_root);
        std::string fstr = path_to_utf8(canon_full);
        if (fstr.size() < rstr.size() || fstr.compare(0, rstr.size(), rstr) != 0) {
            return std::nullopt;
        }
        return canon_full;
    }

    if (scope != "shares") return std::nullopt;

    auto sanitized = sanitize_relative_path(raw_rel_path);
    if (!sanitized.has_value()) return std::nullopt;

    std::size_t slash = sanitized->find('/');
    std::string mount_name = (slash == std::string::npos) ? *sanitized : sanitized->substr(0, slash);
    std::string sub_path = (slash == std::string::npos) ? "" : sanitized->substr(slash + 1);

    std::lock_guard<std::mutex> lock(mu_);
    for (const auto& m : mounts_) {
        if (m.name != mount_name) continue;
        if (sub_path.empty()) {
            return m.abs_path;
        }
        if (!m.is_dir) return std::nullopt;
        auto full = join_safe_relative(m.abs_path, sub_path);
        auto canon_root = std::filesystem::weakly_canonical(m.abs_path, ec);
        auto canon_full = std::filesystem::weakly_canonical(full, ec);
        if (ec) return std::nullopt;
        std::string rstr = path_to_utf8(canon_root);
        std::string fstr = path_to_utf8(canon_full);
        if (fstr.size() < rstr.size() || fstr.compare(0, rstr.size(), rstr) != 0) {
            return std::nullopt;
        }
        return canon_full;
    }
    return std::nullopt;
}

bool ShareIndex::list_entries(
    const std::string& scope,
    const std::string& raw_rel_path,
    std::vector<ShareEntry>& out_entries,
    std::string& err
) const {
    out_entries.clear();
    std::error_code ec;

    if (scope == "shares" && raw_rel_path.empty()) {
        std::lock_guard<std::mutex> lock(mu_);
        for (const auto& m : mounts_) {
            if (!std::filesystem::exists(m.abs_path, ec)) continue;
            ShareEntry e;
            e.name = m.name;
            e.rel_path = m.name;
            e.is_dir = m.is_dir;
            e.size = m.is_dir ? 0 : std::filesystem::file_size(m.abs_path, ec);
            e.mtime_ms = file_mtime_ms(m.abs_path);
            out_entries.push_back(std::move(e));
        }
    } else {
        std::string prefix;
        if (!raw_rel_path.empty()) {
            auto s = sanitize_relative_path(raw_rel_path);
            if (!s.has_value()) {
                err = "Invalid path";
                return false;
            }
            prefix = *s;
        }

        auto target = resolve_abs_path(scope, prefix);
        if (!target.has_value() || !std::filesystem::exists(*target, ec) || !std::filesystem::is_directory(*target, ec)) {
            err = "Directory not found";
            return false;
        }

        for (const auto& entry : std::filesystem::directory_iterator(*target, ec)) {
            std::string name = path_to_utf8(entry.path().filename());
            if (scope == "inbox" && prefix.empty() && name == ".landrop_tmp") {
                continue;
            }
            bool is_dir = entry.is_directory(ec);
            bool is_reg = entry.is_regular_file(ec);
            if (!is_dir && !is_reg) continue;

            ShareEntry e;
            e.name = name;
            e.rel_path = prefix.empty() ? name : (prefix + "/" + name);
            e.is_dir = is_dir;
            e.size = is_dir ? 0 : entry.file_size(ec);
            e.mtime_ms = file_mtime_ms(entry.path());
            out_entries.push_back(std::move(e));
        }
    }

    std::sort(out_entries.begin(), out_entries.end(), [](const ShareEntry& a, const ShareEntry& b) {
        if (a.is_dir != b.is_dir) return a.is_dir > b.is_dir;
        return a.name < b.name;
    });
    return true;
}

std::optional<ShareFileInfo> ShareIndex::resolve_file(
    const std::string& scope,
    const std::string& raw_rel_path
) const {
    if (raw_rel_path.empty()) return std::nullopt;
    auto abs_p = resolve_abs_path(scope, raw_rel_path);
    std::error_code ec;
    if (!abs_p.has_value() || !std::filesystem::is_regular_file(*abs_p, ec)) {
        return std::nullopt;
    }

    ShareFileInfo info;
    info.abs_path = *abs_p;
    info.filename = path_to_utf8(abs_p->filename());
    info.size = std::filesystem::file_size(*abs_p, ec);
    info.mtime_ms = file_mtime_ms(*abs_p);
    info.etag = "\"" + std::to_string(info.size) + "-" + std::to_string(info.mtime_ms) + "\"";
    return info;
}

bool ShareIndex::list_files_recursive(
    const std::string& scope,
    const std::string& raw_rel_path,
    std::vector<ShareEntry>& out_files,
    std::string& err
) const {
    // If raw_rel_path directly resolves to a file, return that single file
    if (!raw_rel_path.empty()) {
        auto f = resolve_file(scope, raw_rel_path);
        if (f.has_value()) {
            auto s = sanitize_relative_path(raw_rel_path);
            ShareEntry e;
            e.name = f->filename;
            e.rel_path = s.value_or(f->filename);
            e.is_dir = false;
            e.size = f->size;
            e.mtime_ms = f->mtime_ms;
            out_files.push_back(std::move(e));
            return true;
        }
    }

    std::vector<ShareEntry> entries;
    if (!list_entries(scope, raw_rel_path, entries, err)) {
        return false;
    }
    for (const auto& e : entries) {
        if (e.is_dir) {
            if (!list_files_recursive(scope, e.rel_path, out_files, err)) {
                return false;
            }
        } else {
            out_files.push_back(e);
        }
    }
    return true;
}

} // namespace landrop
