#include "common/fs_utils.hpp"

#include <chrono>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <random>
#include <sstream>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace landrop {

void init_console_utf8() {
#ifdef _WIN32
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hOut != INVALID_HANDLE_VALUE) {
        DWORD mode = 0;
        if (GetConsoleMode(hOut, &mode)) {
            SetConsoleMode(hOut, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
        }
    }
#endif
}

int get_console_width() {
#ifdef _WIN32
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hOut != INVALID_HANDLE_VALUE) {
        CONSOLE_SCREEN_BUFFER_INFO csbi{};
        if (GetConsoleScreenBufferInfo(hOut, &csbi)) {
            int w = static_cast<int>(csbi.srWindow.Right - csbi.srWindow.Left + 1);
            if (w > 0) return w;
        }
    }
    return 120;
#else
    return 120;
#endif
}

std::filesystem::path path_from_utf8(const std::string& utf8) {
#if defined(__cpp_char8_t)
    return std::filesystem::path(std::u8string(reinterpret_cast<const char8_t*>(utf8.data()), utf8.size()));
#else
    return std::filesystem::u8path(utf8);
#endif
}

std::string path_to_utf8(const std::filesystem::path& path) {
    auto s = path.u8string();
    return std::string(reinterpret_cast<const char*>(s.data()), s.size());
}

std::optional<std::string> sanitize_relative_path(const std::string& raw) {
    if (raw.empty()) return std::nullopt;

    std::string norm = raw;
    for (char& ch : norm) {
        if (ch == '\\') ch = '/';
    }

    // Strip leading slashes
    std::size_t start = 0;
    while (start < norm.size() && norm[start] == '/') ++start;
    norm = norm.substr(start);
    if (norm.empty()) return std::nullopt;

    std::vector<std::string> parts;
    std::size_t pos = 0;
    while (pos < norm.size()) {
        std::size_t slash = norm.find('/', pos);
        std::string part = (slash == std::string::npos) ? norm.substr(pos) : norm.substr(pos, slash - pos);
        pos = (slash == std::string::npos) ? norm.size() : slash + 1;

        if (part.empty()) continue;
        if (part == "." || part == "..") return std::nullopt;
        if (part.size() >= 2 && part[1] == ':') return std::nullopt;

        for (unsigned char c : part) {
            if (c < 0x20 || c == '<' || c == '>' || c == ':' || c == '"' || c == '|' || c == '?' || c == '*') {
                return std::nullopt;
            }
        }
        // Reject trailing space or dot on Windows components
        while (!part.empty() && (part.back() == ' ' || part.back() == '.')) {
            part.pop_back();
        }
        if (part.empty()) return std::nullopt;
        parts.push_back(std::move(part));
    }

    if (parts.empty()) return std::nullopt;
    std::string result;
    for (std::size_t i = 0; i < parts.size(); ++i) {
        if (i > 0) result.push_back('/');
        result += parts[i];
    }
    return result;
}

std::filesystem::path join_safe_relative(const std::filesystem::path& root, const std::string& sanitized_rel) {
    std::filesystem::path out = root;
    std::size_t pos = 0;
    while (pos < sanitized_rel.size()) {
        std::size_t slash = sanitized_rel.find('/', pos);
        std::string part = (slash == std::string::npos)
            ? sanitized_rel.substr(pos)
            : sanitized_rel.substr(pos, slash - pos);
        pos = (slash == std::string::npos) ? sanitized_rel.size() : slash + 1;
        if (!part.empty()) {
            out /= path_from_utf8(part);
        }
    }
    return out;
}

std::filesystem::path resolve_conflict_path(const std::filesystem::path& target, bool overwrite) {
    std::error_code ec;
    if (overwrite || !std::filesystem::exists(target, ec)) {
        return target;
    }

    std::filesystem::path parent = target.parent_path();
    std::string stem = path_to_utf8(target.stem());
    std::string ext = path_to_utf8(target.extension());

    for (int idx = 1; idx < 100000; ++idx) {
        std::filesystem::path candidate = parent / path_from_utf8(stem + " (" + std::to_string(idx) + ")" + ext);
        if (!std::filesystem::exists(candidate, ec)) {
            return candidate;
        }
    }
    return parent / path_from_utf8(stem + "_" + random_hex(4) + ext);
}

bool write_file_at(
    const std::filesystem::path& path,
    uint64_t offset,
    const uint8_t* data,
    std::size_t len,
    std::string& err
) {
    std::error_code ec;
    if (path.has_parent_path()) {
        std::filesystem::create_directories(path.parent_path(), ec);
    }

#ifdef _WIN32
    HANDLE h = CreateFileW(
        path.c_str(),
        GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr
    );
    if (h == INVALID_HANDLE_VALUE) {
        err = "CreateFileW failed (error " + std::to_string(GetLastError()) + ")";
        return false;
    }

    std::size_t total_written = 0;
    while (total_written < len) {
        OVERLAPPED ov{};
        uint64_t cur_off = offset + total_written;
        ov.Offset = static_cast<DWORD>(cur_off & 0xFFFFFFFFULL);
        ov.OffsetHigh = static_cast<DWORD>((cur_off >> 32) & 0xFFFFFFFFULL);

        DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(len - total_written, 16 * 1024 * 1024));
        DWORD written = 0;
        if (!WriteFile(h, data + total_written, chunk, &written, &ov)) {
            err = "WriteFile failed (error " + std::to_string(GetLastError()) + ")";
            CloseHandle(h);
            return false;
        }
        total_written += written;
    }
    CloseHandle(h);
    return true;
#else
    int fd = ::open(path.c_str(), O_CREAT | O_WRONLY, 0644);
    if (fd < 0) {
        err = std::string("open failed: ") + std::strerror(errno);
        return false;
    }
    std::size_t total_written = 0;
    while (total_written < len) {
        ssize_t n = ::pwrite(
            fd,
            data + total_written,
            len - total_written,
            static_cast<off_t>(offset + total_written)
        );
        if (n < 0) {
            if (errno == EINTR) continue;
            err = std::string("pwrite failed: ") + std::strerror(errno);
            ::close(fd);
            return false;
        }
        total_written += static_cast<std::size_t>(n);
    }
    ::close(fd);
    return true;
#endif
}

bool read_file_at(
    const std::filesystem::path& path,
    uint64_t offset,
    uint8_t* buf,
    std::size_t len,
    std::size_t& bytes_read,
    std::string& err
) {
    bytes_read = 0;
    if (len == 0) return true;

#ifdef _WIN32
    HANDLE h = CreateFileW(
        path.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr
    );
    if (h == INVALID_HANDLE_VALUE) {
        err = "CreateFileW(read) failed (error " + std::to_string(GetLastError()) + ")";
        return false;
    }

    while (bytes_read < len) {
        OVERLAPPED ov{};
        uint64_t cur_off = offset + bytes_read;
        ov.Offset = static_cast<DWORD>(cur_off & 0xFFFFFFFFULL);
        ov.OffsetHigh = static_cast<DWORD>((cur_off >> 32) & 0xFFFFFFFFULL);

        DWORD chunk = static_cast<DWORD>(std::min<std::size_t>(len - bytes_read, 16 * 1024 * 1024));
        DWORD got = 0;
        if (!ReadFile(h, buf + bytes_read, chunk, &got, &ov)) {
            DWORD e = GetLastError();
            if (e == ERROR_HANDLE_EOF) {
                break;
            }
            err = "ReadFile failed (error " + std::to_string(e) + ")";
            CloseHandle(h);
            return false;
        }
        if (got == 0) break;
        bytes_read += got;
    }
    CloseHandle(h);
    return true;
#else
    int fd = ::open(path.c_str(), O_RDONLY);
    if (fd < 0) {
        err = std::string("open(read) failed: ") + std::strerror(errno);
        return false;
    }
    while (bytes_read < len) {
        ssize_t n = ::pread(
            fd,
            buf + bytes_read,
            len - bytes_read,
            static_cast<off_t>(offset + bytes_read)
        );
        if (n < 0) {
            if (errno == EINTR) continue;
            err = std::string("pread failed: ") + std::strerror(errno);
            ::close(fd);
            return false;
        }
        if (n == 0) break;
        bytes_read += static_cast<std::size_t>(n);
    }
    ::close(fd);
    return true;
#endif
}

bool ensure_file_size(const std::filesystem::path& path, uint64_t size, std::string& err) {
    std::error_code ec;
    if (path.has_parent_path()) {
        std::filesystem::create_directories(path.parent_path(), ec);
    }
#ifdef _WIN32
    HANDLE h = CreateFileW(
        path.c_str(),
        GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr
    );
    if (h == INVALID_HANDLE_VALUE) {
        err = "CreateFileW(resize) failed (error " + std::to_string(GetLastError()) + ")";
        return false;
    }
    LARGE_INTEGER li{};
    li.QuadPart = static_cast<LONGLONG>(size);
    if (!SetFilePointerEx(h, li, nullptr, FILE_BEGIN) || !SetEndOfFile(h)) {
        err = "SetEndOfFile failed (error " + std::to_string(GetLastError()) + ")";
        CloseHandle(h);
        return false;
    }
    CloseHandle(h);
    return true;
#else
    int fd = ::open(path.c_str(), O_CREAT | O_WRONLY, 0644);
    if (fd < 0) {
        err = std::string("open(resize) failed: ") + std::strerror(errno);
        return false;
    }
    if (::ftruncate(fd, static_cast<off_t>(size)) != 0) {
        err = std::string("ftruncate failed: ") + std::strerror(errno);
        ::close(fd);
        return false;
    }
    ::close(fd);
    return true;
#endif
}

bool atomic_write_text(const std::filesystem::path& path, const std::string& content, std::string& err) {
    std::error_code ec;
    if (path.has_parent_path()) {
        std::filesystem::create_directories(path.parent_path(), ec);
    }
    std::filesystem::path tmp = path;
    tmp += path_from_utf8("." + random_hex(4) + ".tmp");

    {
        std::ofstream ofs(tmp, std::ios::binary | std::ios::trunc);
        if (!ofs) {
            err = "Failed to open temp file for writing";
            return false;
        }
        ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
        ofs.flush();
        if (!ofs.good()) {
            err = "Failed to flush temp file";
            return false;
        }
    }

    if (!atomic_move_file(tmp, path, err)) {
        std::filesystem::remove(tmp, ec);
        return false;
    }
    return true;
}

bool read_all_text(const std::filesystem::path& path, std::string& content, std::string& err) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) {
        err = "Failed to open file for reading";
        return false;
    }
    std::ostringstream oss;
    oss << ifs.rdbuf();
    content = oss.str();
    return true;
}

bool atomic_move_file(const std::filesystem::path& src, const std::filesystem::path& dst, std::string& err) {
    std::error_code ec;
    if (dst.has_parent_path()) {
        std::filesystem::create_directories(dst.parent_path(), ec);
    }
#ifdef _WIN32
    if (MoveFileExW(src.c_str(), dst.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED)) {
        return true;
    }
    err = "MoveFileExW failed (error " + std::to_string(GetLastError()) + ")";
    return false;
#else
    std::filesystem::rename(src, dst, ec);
    if (!ec) return true;
    std::filesystem::copy_file(src, dst, std::filesystem::copy_options::overwrite_existing, ec);
    if (ec) {
        err = "Failed to move file: " + ec.message();
        return false;
    }
    std::filesystem::remove(src, ec);
    return true;
#endif
}

uint64_t available_disk_space(const std::filesystem::path& dir) {
    std::error_code ec;
    auto target = dir;
    if (!std::filesystem::exists(target, ec)) {
        std::filesystem::create_directories(target, ec);
    }
    auto sp = std::filesystem::space(target, ec);
    if (ec) return UINT64_MAX;
    return static_cast<uint64_t>(sp.available);
}

int64_t file_mtime_ms(const std::filesystem::path& path) {
    std::error_code ec;
    auto ftime = std::filesystem::last_write_time(path, ec);
    if (ec) return 0;
    auto sctp = std::chrono::time_point_cast<std::chrono::milliseconds>(
        ftime - std::filesystem::file_time_type::clock::now() + std::chrono::system_clock::now()
    );
    return sctp.time_since_epoch().count();
}

int64_t now_epoch_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()
    ).count();
}

std::string random_hex(std::size_t num_bytes) {
    static thread_local std::mt19937_64 rng([]() {
        std::random_device rd;
        std::seed_seq seq{rd(), rd(), rd(), rd()};
        return std::mt19937_64(seq);
    }());
    std::uniform_int_distribution<unsigned int> dist(0, 255);
    std::ostringstream oss;
    oss << std::hex << std::nouppercase << std::setfill('0');
    for (std::size_t i = 0; i < num_bytes; ++i) {
        oss << std::setw(2) << dist(rng);
    }
    return oss.str();
}

std::string format_bytes(uint64_t bytes) {
    const char* units[] = {"B", "KB", "MB", "GB", "TB"};
    double val = static_cast<double>(bytes);
    int idx = 0;
    while (val >= 1024.0 && idx < 4) {
        val /= 1024.0;
        ++idx;
    }
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(idx == 0 ? 0 : 2) << val << " " << units[idx];
    return oss.str();
}

} // namespace landrop
