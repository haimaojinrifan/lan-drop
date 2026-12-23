#pragma once
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>

namespace landrop {

uint32_t crc32_update(uint32_t crc, const uint8_t* data, std::size_t len);
uint32_t crc32_compute(const uint8_t* data, std::size_t len);
std::string crc32_to_hex(uint32_t value);

class Sha256 {
public:
    Sha256();
    void update(const uint8_t* data, std::size_t len);
    void update(const std::string& text);
    std::string final_hex();

private:
    void transform(const uint8_t block[64]);
    uint32_t state_[8];
    uint64_t bit_len_ = 0;
    uint8_t buffer_[64];
    std::size_t buffer_len_ = 0;
};

std::string sha256_hex(const uint8_t* data, std::size_t len);
std::string sha256_hex(const std::string& text);
bool sha256_file_hex(const std::filesystem::path& path, std::string& out_hex, std::string& err);

// Fast fingerprint shared between C++ CLI and Browser JS:
// SHA-256(rel_path + "\n" + size + "\n" + mtime_ms + "\n" + head(<=64KB) + tail(<=64KB))
bool compute_fast_fingerprint(
    const std::filesystem::path& file_path,
    const std::string& rel_path,
    uint64_t file_size,
    int64_t mtime_ms,
    std::string& out_fingerprint,
    std::string& err
);

} // namespace landrop
