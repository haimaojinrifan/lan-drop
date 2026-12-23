#include "common/hash.hpp"
#include "common/fs_utils.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <iomanip>
#include <sstream>
#include <vector>

namespace landrop {

namespace {

const std::array<uint32_t, 256>& crc32_table() {
    static const auto table = []() {
        std::array<uint32_t, 256> t{};
        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t c = i;
            for (int k = 0; k < 8; ++k) {
                c = (c & 1U) ? (0xEDB88320U ^ (c >> 1U)) : (c >> 1U);
            }
            t[i] = c;
        }
        return t;
    }();
    return table;
}

inline uint32_t rotr(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32U - n));
}

constexpr uint32_t kSha256K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

} // namespace

uint32_t crc32_update(uint32_t crc, const uint8_t* data, std::size_t len) {
    const auto& table = crc32_table();
    uint32_t c = crc ^ 0xFFFFFFFFU;
    for (std::size_t i = 0; i < len; ++i) {
        c = table[(c ^ data[i]) & 0xFFU] ^ (c >> 8U);
    }
    return c ^ 0xFFFFFFFFU;
}

uint32_t crc32_compute(const uint8_t* data, std::size_t len) {
    return crc32_update(0U, data, len);
}

std::string crc32_to_hex(uint32_t value) {
    std::ostringstream oss;
    oss << std::hex << std::nouppercase << std::setw(8) << std::setfill('0') << value;
    return oss.str();
}

Sha256::Sha256() {
    state_[0] = 0x6a09e667;
    state_[1] = 0xbb67ae85;
    state_[2] = 0x3c6ef372;
    state_[3] = 0xa54ff53a;
    state_[4] = 0x510e527f;
    state_[5] = 0x9b05688c;
    state_[6] = 0x1f83d9ab;
    state_[7] = 0x5be0cd19;
    bit_len_ = 0;
    buffer_len_ = 0;
}

void Sha256::transform(const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = (static_cast<uint32_t>(block[i * 4]) << 24) |
               (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
               (static_cast<uint32_t>(block[i * 4 + 2]) << 8) |
               (static_cast<uint32_t>(block[i * 4 + 3]));
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = state_[0];
    uint32_t b = state_[1];
    uint32_t c = state_[2];
    uint32_t d = state_[3];
    uint32_t e = state_[4];
    uint32_t f = state_[5];
    uint32_t g = state_[6];
    uint32_t h = state_[7];

    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + kSha256K[i] + w[i];
        uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    state_[0] += a;
    state_[1] += b;
    state_[2] += c;
    state_[3] += d;
    state_[4] += e;
    state_[5] += f;
    state_[6] += g;
    state_[7] += h;
}

void Sha256::update(const uint8_t* data, std::size_t len) {
    std::size_t i = 0;
    if (buffer_len_ > 0) {
        std::size_t to_copy = std::min(len, 64 - buffer_len_);
        std::memcpy(buffer_ + buffer_len_, data, to_copy);
        buffer_len_ += to_copy;
        i += to_copy;
        if (buffer_len_ == 64) {
            transform(buffer_);
            bit_len_ += 512;
            buffer_len_ = 0;
        }
    }
    while (i + 64 <= len) {
        transform(data + i);
        bit_len_ += 512;
        i += 64;
    }
    if (i < len) {
        buffer_len_ = len - i;
        std::memcpy(buffer_, data + i, buffer_len_);
    }
}

void Sha256::update(const std::string& text) {
    update(reinterpret_cast<const uint8_t*>(text.data()), text.size());
}

std::string Sha256::final_hex() {
    uint64_t total_bits = bit_len_ + static_cast<uint64_t>(buffer_len_) * 8ULL;
    buffer_[buffer_len_++] = 0x80;
    if (buffer_len_ > 56) {
        std::memset(buffer_ + buffer_len_, 0, 64 - buffer_len_);
        transform(buffer_);
        buffer_len_ = 0;
    }
    std::memset(buffer_ + buffer_len_, 0, 56 - buffer_len_);
    for (int i = 0; i < 8; ++i) {
        buffer_[56 + i] = static_cast<uint8_t>((total_bits >> ((7 - i) * 8)) & 0xFFU);
    }
    transform(buffer_);

    std::ostringstream oss;
    oss << std::hex << std::nouppercase << std::setfill('0');
    for (int i = 0; i < 8; ++i) {
        oss << std::setw(8) << state_[i];
    }
    return oss.str();
}

std::string sha256_hex(const uint8_t* data, std::size_t len) {
    Sha256 ctx;
    ctx.update(data, len);
    return ctx.final_hex();
}

std::string sha256_hex(const std::string& text) {
    Sha256 ctx;
    ctx.update(text);
    return ctx.final_hex();
}

bool sha256_file_hex(const std::filesystem::path& path, std::string& out_hex, std::string& err) {
    std::error_code ec;
    uint64_t size = std::filesystem::file_size(path, ec);
    if (ec) {
        err = "Failed to get file size: " + ec.message();
        return false;
    }
    Sha256 ctx;
    std::vector<uint8_t> buf(256 * 1024);
    uint64_t offset = 0;
    while (offset < size) {
        std::size_t to_read = static_cast<std::size_t>(std::min<uint64_t>(buf.size(), size - offset));
        std::size_t got = 0;
        if (!read_file_at(path, offset, buf.data(), to_read, got, err)) {
            return false;
        }
        if (got == 0) break;
        ctx.update(buf.data(), got);
        offset += got;
    }
    out_hex = ctx.final_hex();
    return true;
}

bool compute_fast_fingerprint(
    const std::filesystem::path& file_path,
    const std::string& rel_path,
    uint64_t file_size,
    int64_t mtime_ms,
    std::string& out_fingerprint,
    std::string& err
) {
    Sha256 ctx;
    ctx.update(rel_path + "\n" + std::to_string(file_size) + "\n" + std::to_string(mtime_ms) + "\n");

    constexpr uint64_t kSampleSize = 65536ULL;
    if (file_size > 0) {
        uint64_t head_len = std::min<uint64_t>(file_size, kSampleSize);
        std::vector<uint8_t> buf(static_cast<std::size_t>(head_len));
        std::size_t got = 0;
        if (!read_file_at(file_path, 0, buf.data(), buf.size(), got, err)) {
            return false;
        }
        ctx.update(buf.data(), got);

        if (file_size > kSampleSize) {
            uint64_t tail_len = std::min<uint64_t>(file_size - kSampleSize, kSampleSize);
            uint64_t tail_offset = file_size - tail_len;
            buf.resize(static_cast<std::size_t>(tail_len));
            got = 0;
            if (!read_file_at(file_path, tail_offset, buf.data(), buf.size(), got, err)) {
                return false;
            }
            ctx.update(buf.data(), got);
        }
    }

    out_fingerprint = ctx.final_hex();
    return true;
}

} // namespace landrop
