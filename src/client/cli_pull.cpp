#include "client/cli_pull.hpp"
#include "client/cli_push.hpp"
#include "common/fs_utils.hpp"

#include <httplib.h>
#include <nlohmann/json.hpp>

#include <chrono>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <vector>

namespace landrop {

using json = nlohmann::json;

namespace {

std::string url_encode_query(const std::string& input) {
    std::ostringstream oss;
    oss << std::hex << std::uppercase << std::setfill('0');
    for (unsigned char c : input) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
            c == '-' || c == '_' || c == '.' || c == '~' || c == '/') {
            oss << static_cast<char>(c);
        } else {
            oss << '%' << std::setw(2) << static_cast<int>(c);
        }
    }
    return oss.str();
}

bool auth_pull_client(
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
    if (!hres || hres->status != 200) {
        err = "Failed to connect to " + host_port;
        return false;
    }
    try {
        json hj = json::parse(hres->body);
        if (!hj.value("auth_required", true)) return true;
    } catch (...) {
        err = "Malformed /api/health response";
        return false;
    }

    if (pin.empty()) {
        err = "Server requires PIN authentication. Pass --pin <PIN> or --token <TOKEN>.";
        return false;
    }
    auto ares = cli.Post("/api/auth/pin", json{{"pin", pin}}.dump(), "application/json");
    if (!ares || ares->status != 200) {
        err = "PIN authentication failed";
        return false;
    }
    token = json::parse(ares->body).at("token").get<std::string>();
    return true;
}

} // namespace

PullResult run_cli_pull(const PullOptions& opts) {
    PullResult result;
    std::string host_port;
    std::string url_path;
    if (!parse_server_url(opts.server_url, host_port, url_path)) {
        result.error = "Invalid server URL: " + opts.server_url;
        return result;
    }

    std::string remote_path = opts.remote_path.empty() ? url_path : opts.remote_path;
    std::string token = opts.token;
    if (!auth_pull_client(host_port, opts.pin, token, result.error)) {
        return result;
    }

    httplib::Headers auth_headers;
    if (!token.empty()) auth_headers.emplace("X-Auth-Token", token);

    httplib::Client cli(host_port);
    cli.set_connection_timeout(10, 0);
    cli.set_read_timeout(120, 0);

    std::string list_url = "/api/files?scope=" + url_encode_query(opts.scope) +
                           "&path=" + url_encode_query(remote_path) + "&recursive=1";
    auto lres = cli.Get(list_url, auth_headers);
    if (!lres || lres->status != 200) {
        result.error = "Failed to list remote files" +
            (lres ? (" (HTTP " + std::to_string(lres->status) + ": " + lres->body + ")") : "");
        return result;
    }

    json lj = json::parse(lres->body);
    auto entries = lj.at("entries");
    if (!entries.is_array() || entries.empty()) {
        result.error = "No remote files found";
        return result;
    }

    std::error_code ec;
    std::filesystem::create_directories(opts.out_dir, ec);

    for (const auto& entry : entries) {
        std::string rel_path = entry.at("rel_path").get<std::string>();
        auto safe_rel = sanitize_relative_path(rel_path);
        if (!safe_rel.has_value()) continue;

        std::filesystem::path target_raw = join_safe_relative(opts.out_dir, *safe_rel);
        std::filesystem::path part_file = target_raw;
        part_file += path_from_utf8(".ldpart");
        std::filesystem::path etag_file = target_raw;
        etag_file += path_from_utf8(".ldetag");

        std::string dl_url = "/api/files/download?scope=" + url_encode_query(opts.scope) +
                             "&path=" + url_encode_query(rel_path);

        // HEAD to inspect total size and ETag
        auto head_res = cli.Head(dl_url, auth_headers);
        if (!head_res || head_res->status != 200) {
            result.error = "HEAD failed for " + rel_path;
            return result;
        }
        uint64_t total_size = 0;
        if (head_res->has_header("Content-Length")) {
            total_size = std::stoull(head_res->get_header_value("Content-Length"));
        }
        std::string remote_etag = head_res->has_header("ETag") ? head_res->get_header_value("ETag") : "";

        uint64_t resume_offset = 0;
        if (std::filesystem::exists(part_file, ec) && std::filesystem::exists(etag_file, ec)) {
            std::string saved_etag;
            std::string rerr;
            if (read_all_text(etag_file, saved_etag, rerr) && saved_etag == remote_etag) {
                uint64_t existing_sz = std::filesystem::file_size(part_file, ec);
                if (!ec && existing_sz > 0 && existing_sz <= total_size) {
                    resume_offset = existing_sz;
                }
            }
        }

        if (resume_offset == 0) {
            std::string perr;
            if (!ensure_file_size(part_file, 0, perr)) {
                result.error = "Failed to initialize part file: " + perr;
                return result;
            }
            if (!remote_etag.empty()) {
                atomic_write_text(etag_file, remote_etag, perr);
            }
        } else {
            result.any_resumed = true;
        }

        if (!opts.quiet) {
            std::cout << (resume_offset > 0 ? "[续传下载] " : "[下载] ") << rel_path
                      << " (" << format_bytes(total_size) << ", 起始偏移 " << format_bytes(resume_offset) << ")\n";
        }

        if (resume_offset < total_size) {
            httplib::Headers dl_headers = auth_headers;
            if (resume_offset > 0) {
                dl_headers.emplace("Range", "bytes=" + std::to_string(resume_offset) + "-");
                if (!remote_etag.empty()) {
                    dl_headers.emplace("If-Range", remote_etag);
                }
            }

            uint64_t write_offset = resume_offset;
            uint64_t rx_this_run = 0;
            bool aborted_for_test = false;
            std::string write_err;
            auto start_tp = std::chrono::steady_clock::now();

            auto gres = cli.Get(
                dl_url,
                dl_headers,
                [&](const httplib::Response& resp) -> bool {
                    if (resp.status == 200 && resume_offset > 0) {
                        // Server ignored Range (ETag changed): restart from 0
                        write_offset = 0;
                        std::string perr;
                        ensure_file_size(part_file, 0, perr);
                    }
                    return resp.status == 200 || resp.status == 206;
                },
                [&](const char* data, std::size_t data_length) -> bool {
                    std::size_t to_write = data_length;
                    if (opts.stop_after_bytes > 0 && (rx_this_run + to_write) >= opts.stop_after_bytes) {
                        to_write = static_cast<std::size_t>(opts.stop_after_bytes - rx_this_run);
                        aborted_for_test = true;
                    }
                    if (to_write > 0) {
                        if (!write_file_at(part_file, write_offset, reinterpret_cast<const uint8_t*>(data), to_write, write_err)) {
                            return false;
                        }
                        write_offset += to_write;
                        rx_this_run += to_write;
                    }
                    if (!opts.quiet && total_size > 0) {
                        double sec = std::max(0.001, std::chrono::duration<double>(
                            std::chrono::steady_clock::now() - start_tp).count());
                        int pct = static_cast<int>((write_offset * 100ULL) / total_size);
                        std::cout << "\r  进度: " << pct << "% (" << format_bytes(write_offset) << " / "
                                  << format_bytes(total_size) << ") · "
                                  << format_bytes(static_cast<uint64_t>(rx_this_run / sec)) << "/s   " << std::flush;
                    }
                    return !aborted_for_test;
                }
            );

            if (!opts.quiet) std::cout << "\n";
            result.bytes_transferred += rx_this_run;

            if (aborted_for_test) {
                result.ok = false;
                result.error = "Stopped early via stop_after_bytes";
                return result;
            }
            if (!write_err.empty()) {
                result.error = write_err;
                return result;
            }
            if (!gres || (gres->status != 200 && gres->status != 206)) {
                result.error = "Download failed for " + rel_path +
                    (gres ? (" (HTTP " + std::to_string(gres->status) + ")") : " (connection failed)");
                return result;
            }
            if (write_offset != total_size) {
                result.error = "Download incomplete: expected " + std::to_string(total_size) +
                               ", got " + std::to_string(write_offset);
                return result;
            }
        }

        std::filesystem::path final_path = resolve_conflict_path(target_raw, opts.overwrite);
        if (!atomic_move_file(part_file, final_path, result.error)) {
            return result;
        }
        std::filesystem::remove(etag_file, ec);

        result.files_downloaded++;
        result.last_saved_file = final_path;
        if (!opts.quiet) {
            std::cout << "  ✔ 已保存到 " << path_to_utf8(final_path) << "\n";
        }
    }

    result.ok = true;
    return result;
}

} // namespace landrop
