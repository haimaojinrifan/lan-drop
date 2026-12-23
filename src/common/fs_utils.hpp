#pragma once
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>

namespace landrop {

void init_console_utf8();
int get_console_width();

std::filesystem::path path_from_utf8(const std::string& utf8);
std::string path_to_utf8(const std::filesystem::path& path);

// Normalizes separators to '/', strips leading slashes, rejects '..', '.', control chars,
// drive prefixes, and unsafe Windows filename characters.
std::optional<std::string> sanitize_relative_path(const std::string& raw);

// Joins root with an already-sanitized relative path safely.
std::filesystem::path join_safe_relative(const std::filesystem::path& root, const std::string& sanitized_rel);

// If overwrite is false and target exists, returns "stem (1).ext", "stem (2).ext", etc.
std::filesystem::path resolve_conflict_path(const std::filesystem::path& target, bool overwrite);

// Thread-safe 64-bit positional file I/O (supports >4GB files).
bool write_file_at(
    const std::filesystem::path& path,
    uint64_t offset,
    const uint8_t* data,
    std::size_t len,
    std::string& err
);

bool read_file_at(
    const std::filesystem::path& path,
    uint64_t offset,
    uint8_t* buf,
    std::size_t len,
    std::size_t& bytes_read,
    std::string& err
);

bool ensure_file_size(const std::filesystem::path& path, uint64_t size, std::string& err);

bool atomic_write_text(const std::filesystem::path& path, const std::string& content, std::string& err);
bool read_all_text(const std::filesystem::path& path, std::string& content, std::string& err);
bool atomic_move_file(const std::filesystem::path& src, const std::filesystem::path& dst, std::string& err);

uint64_t available_disk_space(const std::filesystem::path& dir);
int64_t file_mtime_ms(const std::filesystem::path& path);
int64_t now_epoch_ms();
std::string random_hex(std::size_t num_bytes);
std::string format_bytes(uint64_t bytes);

} // namespace landrop
