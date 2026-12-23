#include "client/cli_push.hpp"
#include "common/fs_utils.hpp"
#include "common/hash.hpp"

#include <httplib.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <iostream>
#include <mutex>
#include <thread>
#include <unordered_set>
#include <vector>

namespace landrop {

using json = nlohmann::json;

bool parse_server_url(const std::string& raw_url, std::string& out_host_port, std::string& out_path) {
    if (raw_url.empty()) return false;
    std::string s = raw_url;
    std::string scheme = "http://";
    if (s.rfind("http://", 0) == 0) {
        s = s.substr(7);
    } else if (s.rfind("https://", 0) == 0) {
        scheme = "https://";
        s = s.substr(8);
    }
    std::size_t slash = s.find('/');
    std::string authority = (slash == std::string::npos) ? s : s.substr(0, slash);
    out_path = (slash == std::string::npos) ? "" : s.substr(slash + 1);
    while (!out_path.empty() && out_path.back() == '/') out_path.pop_back();
    if (authority.empty()) return false;
    out_host_port = scheme + authority;
    return true;
}

namespace {

bool authenticate_client(
    const std::string& host_port,
    const std::string& pin,
    std::string& token,
    std::string& err
) {
    if (!token.empty()) return true;
    httplib::Client cli(host_port);
    cli.set_connection_timeout(10, 0);
    cli.set_read_timeout(30, 0);

    auto hres = cli.Get("/api/health");
    if (!hres) {
        err = "Failed to connect to " + host_port;
        return false;
    }
    if (hres->status != 200) {
        err = "Server health check failed: HTTP " + std::to_string(hres->status);
        return false;
    }
    try {
        json hj = json::parse(hres->body);
        if (!hj.value("auth_required", true)) {
            return true;
        }
    } catch (...) {
        err = "Invalid response from server /api/health";
        return false;
    }

    if (pin.empty()) {
        err = "Server requires PIN authentication. Pass --pin <PIN> or --token <TOKEN>.";
        return false;
    }

    json body = {{"pin", pin}};
    auto ares = cli.Post("/api/auth/pin", body.dump(), "application/json");
    if (!ares) {
        err = "Failed to reach /api/auth/pin";
        return false;
    }
    if (ares->status != 200) {
        err = "PIN authentication rejected (HTTP " + std::to_string(ares->status) + ")";
        return false;
    }
    try {
        json aj = json::parse(ares->body);
        token = aj.at("token").get<std::string>();
        return true;
    } catch (...) {
        err = "Malformed /api/auth/pin response";
        return false;
    }
}

struct FileItem {
    std::filesystem::path abs_path;
    std::string rel_path;
};

bool collect_files(const std::filesystem::path& local_path, std::vector<FileItem>& out, std::string& err) {
    std::error_code ec;
    if (!std::filesystem::exists(local_path, ec)) {
        err = "Local path does not exist: " + path_to_utf8(local_path);
        return false;
    }
    if (std::filesystem::is_regular_file(local_path, ec)) {
        out.push_back(FileItem{local_path, path_to_utf8(local_path.filename())});
        return true;
    }
    if (!std::filesystem::is_directory(local_path, ec)) {
        err = "Unsupported path type: " + path_to_utf8(local_path);
        return false;
    }

    std::string root_name = path_to_utf8(local_path.filename());
    if (root_name.empty()) root_name = "folder";

    for (auto it = std::filesystem::recursive_directory_iterator(local_path, ec);
         !ec && it != std::filesystem::recursive_directory_iterator();
         it.increment(ec)) {
        if (!it->is_regular_file(ec)) continue;
        auto rel = std::filesystem::relative(it->path(), local_path, ec);
        if (ec) continue;
        std::string rel_str = path_to_utf8(rel);
        for (char& ch : rel_str) {
            if (ch == '\\') ch = '/';
        }
        out.push_back(FileItem{it->path(), root_name + "/" + rel_str});
    }
    std::sort(out.begin(), out.end(), [](const FileItem& a, const FileItem& b) {
        return a.rel_path < b.rel_path;
    });
    return true;
}

} // namespace

PushResult run_cli_push(const PushOptions& opts) {
    PushResult result;
    std::string host_port;
    std::string ignored_path;
    if (!parse_server_url(opts.server_url, host_port, ignored_path)) {
        result.error = "Invalid server URL: " + opts.server_url;
        return result;
    }

    std::vector<FileItem> files;
    if (!collect_files(opts.local_path, files, result.error)) {
        return result;
    }
    if (files.empty()) {
        result.error = "No regular files found to upload";
        return result;
    }

    std::string token = opts.token;
    if (!authenticate_client(host_port, opts.pin, token, result.error)) {
        return result;
    }

    int concurrency = std::clamp(opts.concurrency, 1, 16);

    for (const auto& item : files) {
        std::error_code ec;
        uint64_t file_size = std::filesystem::file_size(item.abs_path, ec);
        if (ec) {
            result.error = "Failed to stat file: " + path_to_utf8(item.abs_path);
            return result;
        }
        int64_t mtime_ms = file_mtime_ms(item.abs_path);

        std::string fingerprint;
        if (!compute_fast_fingerprint(item.abs_path, item.rel_path, file_size, mtime_ms, fingerprint, result.error)) {
            return result;
        }

        httplib::Headers auth_headers;
        if (!token.empty()) auth_headers.emplace("X-Auth-Token", token);

        httplib::Client ctrl_cli(host_port);
        ctrl_cli.set_connection_timeout(10, 0);
        ctrl_cli.set_read_timeout(60, 0);

        json init_req = {
            {"relative_path", item.rel_path},
            {"file_size", file_size},
            {"mtime_ms", mtime_ms},
            {"fingerprint", fingerprint},
            {"chunk_size", opts.chunk_size},
            {"overwrite", opts.overwrite}
        };

        auto init_res = ctrl_cli.Post("/api/uploads/init", auth_headers, init_req.dump(), "application/json");
        if (!init_res || init_res->status != 200) {
            result.error = "Init upload failed" +
                (init_res ? (" (HTTP " + std::to_string(init_res->status) + ": " + init_res->body + ")") : " (connection failed)");
            return result;
        }

        json init_json = json::parse(init_res->body);
        std::string upload_id = init_json.at("upload_id").get<std::string>();
        uint32_t chunk_size = init_json.at("chunk_size").get<uint32_t>();
        uint32_t total_chunks = init_json.at("total_chunks").get<uint32_t>();
        bool resumed = init_json.value("resumed", false);
        if (resumed) result.any_resumed = true;

        std::unordered_set<uint32_t> done_set;
        if (init_json.contains("received_chunks")) {
            for (uint32_t idx : init_json["received_chunks"].get<std::vector<uint32_t>>()) {
                done_set.insert(idx);
            }
        }

        std::vector<uint32_t> missing;
        for (uint32_t i = 0; i < total_chunks; ++i) {
            if (done_set.count(i) == 0) missing.push_back(i);
        }

        if (opts.max_chunks_to_send >= 0 &&
            static_cast<std::size_t>(opts.max_chunks_to_send) < missing.size()) {
            missing.resize(static_cast<std::size_t>(opts.max_chunks_to_send));
        }

        uint64_t already_bytes = 0;
        for (uint32_t idx : done_set) {
            uint64_t off = static_cast<uint64_t>(idx) * chunk_size;
            already_bytes += std::min<uint64_t>(chunk_size, file_size - off);
        }

        if (!opts.quiet) {
            std::cout << (resumed ? "[续传] " : "[上传] ") << item.rel_path
                      << " (" << format_bytes(file_size) << ", "
                      << done_set.size() << "/" << total_chunks << " 已完成)\n";
        }

        std::atomic<std::size_t> cursor{0};
        std::atomic<uint64_t> sent_now{0};
        std::atomic<bool> failed{false};
        std::mutex err_mu;
        std::string worker_err;
        auto start_tp = std::chrono::steady_clock::now();

        int num_workers = std::min<int>(concurrency, std::max<int>(1, static_cast<int>(missing.size())));
        std::vector<std::thread> workers;
        for (int w = 0; w < num_workers; ++w) {
            workers.emplace_back([&]() {
                httplib::Client cli(host_port);
                cli.set_connection_timeout(10, 0);
                cli.set_read_timeout(120, 0);
                cli.set_write_timeout(120, 0);
                cli.set_keep_alive(true);

                std::vector<uint8_t> buf(chunk_size);
                while (!failed.load()) {
                    std::size_t pos = cursor.fetch_add(1);
                    if (pos >= missing.size()) break;
                    uint32_t idx = missing[pos];

                    uint64_t off = static_cast<uint64_t>(idx) * chunk_size;
                    std::size_t len = static_cast<std::size_t>(std::min<uint64_t>(chunk_size, file_size - off));
                    std::size_t got = 0;
                    std::string rerr;
                    if (!read_file_at(item.abs_path, off, buf.data(), len, got, rerr) || got != len) {
                        std::lock_guard<std::mutex> lk(err_mu);
                        worker_err = "Failed reading chunk #" + std::to_string(idx) + ": " + rerr;
                        failed.store(true);
                        return;
                    }

                    std::string crc = crc32_to_hex(crc32_compute(buf.data(), len));
                    std::string url = "/api/uploads/" + upload_id + "/chunks/" + std::to_string(idx);
                    httplib::Headers hdrs = auth_headers;
                    hdrs.emplace("X-Chunk-CRC32", crc);

                    bool chunk_ok = false;
                    for (int attempt = 0; attempt < 5; ++attempt) {
                        auto put_res = cli.Put(
                            url,
                            hdrs,
                            reinterpret_cast<const char*>(buf.data()),
                            len,
                            "application/octet-stream"
                        );
                        if (put_res && put_res->status == 200) {
                            chunk_ok = true;
                            break;
                        }
                        if (put_res && (put_res->status == 400 || put_res->status == 404 || put_res->status == 401)) {
                            std::lock_guard<std::mutex> lk(err_mu);
                            worker_err = "Chunk #" + std::to_string(idx) + " rejected: HTTP " +
                                         std::to_string(put_res->status) + " " + put_res->body;
                            failed.store(true);
                            return;
                        }
                        std::this_thread::sleep_for(std::chrono::milliseconds(300 * (1 << attempt)));
                    }

                    if (!chunk_ok) {
                        std::lock_guard<std::mutex> lk(err_mu);
                        worker_err = "Chunk #" + std::to_string(idx) + " failed after retries";
                        failed.store(true);
                        return;
                    }

                    uint64_t now_bytes = sent_now.fetch_add(len) + len;
                    if (!opts.quiet) {
                        double sec = std::max(0.001, std::chrono::duration<double>(
                            std::chrono::steady_clock::now() - start_tp).count());
                        uint64_t total_done = already_bytes + now_bytes;
                        int pct = file_size == 0 ? 100 : static_cast<int>((total_done * 100ULL) / file_size);
                        std::lock_guard<std::mutex> lk(err_mu);
                        std::cout << "\r  进度: " << pct << "% (" << format_bytes(total_done) << " / "
                                  << format_bytes(file_size) << ") · "
                                  << format_bytes(static_cast<uint64_t>(now_bytes / sec)) << "/s   " << std::flush;
                    }
                }
            });
        }

        for (auto& t : workers) t.join();
        if (!opts.quiet && !missing.empty()) std::cout << "\n";

        if (failed.load()) {
            result.error = worker_err;
            return result;
        }

        result.bytes_transferred += sent_now.load();

        // Testing hook: intentionally abort before complete()
        if (opts.max_chunks_to_send >= 0 &&
            (done_set.size() + missing.size()) < total_chunks) {
            result.ok = false;
            result.error = "Aborted early via max_chunks_to_send";
            return result;
        }

        auto comp_res = ctrl_cli.Post("/api/uploads/" + upload_id + "/complete", auth_headers, "", "application/json");
        if (!comp_res || comp_res->status != 200) {
            result.error = "Complete upload failed" +
                (comp_res ? (" (HTTP " + std::to_string(comp_res->status) + ": " + comp_res->body + ")") : "");
            return result;
        }

        try {
            json cj = json::parse(comp_res->body);
            result.last_saved_path = cj.value("saved_path", item.rel_path);
        } catch (...) {
            result.last_saved_path = item.rel_path;
        }
        result.files_uploaded++;
        if (!opts.quiet) {
            std::cout << "  ✔ 完成 -> " << result.last_saved_path << "\n";
        }
    }

    result.ok = true;
    return result;
}

} // namespace landrop
