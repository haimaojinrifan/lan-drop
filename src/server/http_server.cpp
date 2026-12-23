#include "server/http_server.hpp"
#include "common/fs_utils.hpp"
#include "common/net_utils.hpp"
#include "server/qr_terminal.hpp"
#include "web_assets.hpp"

#include <httplib.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <iomanip>
#include <sstream>
#include <vector>

namespace landrop {

using json = nlohmann::json;

namespace {

std::string url_encode_rfc5987(const std::string& input) {
    std::ostringstream oss;
    oss << std::hex << std::uppercase << std::setfill('0');
    for (unsigned char c : input) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
            c == '-' || c == '_' || c == '.' || c == '~') {
            oss << static_cast<char>(c);
        } else {
            oss << '%' << std::setw(2) << static_cast<int>(c);
        }
    }
    return oss.str();
}

std::string ascii_fallback_filename(const std::string& input) {
    std::string out;
    out.reserve(input.size());
    for (unsigned char c : input) {
        if (c >= 0x20 && c < 0x7F && c != '"' && c != '\\' && c != ';') {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('_');
        }
    }
    return out.empty() ? "download.bin" : out;
}

std::string parse_cookie_value(const std::string& cookie_header, const std::string& key) {
    std::size_t pos = 0;
    while (pos < cookie_header.size()) {
        while (pos < cookie_header.size() && (cookie_header[pos] == ' ' || cookie_header[pos] == ';')) {
            ++pos;
        }
        std::size_t semi = cookie_header.find(';', pos);
        std::string pair = (semi == std::string::npos)
            ? cookie_header.substr(pos)
            : cookie_header.substr(pos, semi - pos);
        pos = (semi == std::string::npos) ? cookie_header.size() : semi + 1;

        std::size_t eq = pair.find('=');
        if (eq == std::string::npos) continue;
        std::string k = pair.substr(0, eq);
        while (!k.empty() && k.back() == ' ') k.pop_back();
        if (k == key) {
            std::string v = pair.substr(eq + 1);
            while (!v.empty() && v.front() == ' ') v.erase(v.begin());
            while (!v.empty() && v.back() == ' ') v.pop_back();
            return v;
        }
    }
    return {};
}

std::string extract_request_token(const httplib::Request& req) {
    if (req.has_header("X-Auth-Token")) {
        return req.get_header_value("X-Auth-Token");
    }
    if (req.has_param("t")) {
        return req.get_param_value("t");
    }
    if (req.has_param("token")) {
        return req.get_param_value("token");
    }
    if (req.has_header("Cookie")) {
        return parse_cookie_value(req.get_header_value("Cookie"), "landrop_token");
    }
    return {};
}

void send_json(httplib::Response& res, int status, const json& body) {
    res.status = status;
    res.set_content(body.dump(), "application/json; charset=utf-8");
}

json session_to_json(const UploadSessionInfo& s) {
    return json{
        {"upload_id", s.upload_id},
        {"fingerprint", s.fingerprint},
        {"relative_path", s.relative_path},
        {"file_size", s.file_size},
        {"mtime_ms", s.mtime_ms},
        {"chunk_size", s.chunk_size},
        {"total_chunks", s.total_chunks},
        {"received_chunks", s.received_chunks},
        {"received_bytes", s.received_bytes},
        {"created_at_ms", s.created_at_ms},
        {"updated_at_ms", s.updated_at_ms}
    };
}

int upload_err_to_http(UploadErrorCode code) {
    switch (code) {
        case UploadErrorCode::Ok: return 200;
        case UploadErrorCode::BadRequest: return 400;
        case UploadErrorCode::NotFound: return 404;
        case UploadErrorCode::ChecksumMismatch: return 422;
        case UploadErrorCode::InsufficientStorage: return 507;
        case UploadErrorCode::Conflict: return 409;
        case UploadErrorCode::InternalError: return 500;
    }
    return 500;
}

} // namespace

HttpServer::HttpServer(
    ServerConfig cfg,
    AuthManager& auth,
    UploadStore& upload_store,
    ShareIndex& share_index
)
    : cfg_(std::move(cfg)),
      auth_(auth),
      upload_store_(upload_store),
      share_index_(share_index),
      server_(std::make_unique<httplib::Server>()) {
    server_->set_payload_max_length(64ULL * 1024ULL * 1024ULL);
    server_->set_read_timeout(120, 0);
    server_->set_write_timeout(120, 0);
    server_->set_keep_alive_max_count(1000);
    register_routes();
}

HttpServer::~HttpServer() {
    stop();
}

void HttpServer::register_routes() {
    auto require_auth = [this](const httplib::Request& req, httplib::Response& res) -> bool {
        if (!auth_.is_enabled()) return true;
        std::string tok = extract_request_token(req);
        if (auth_.verify_token(tok)) return true;
        send_json(res, 401, {{"error", "Unauthorized: valid PIN or token required"}});
        return false;
    };

    // Embedded Web UI assets
    server_->Get("/", [](const httplib::Request&, httplib::Response& res) {
        auto v = assets::index_html();
        res.set_content(v.data(), v.size(), "text/html; charset=utf-8");
    });
    // Short QR login route: validates token, sets Cookie, redirects cleanly to /
    server_->Get(R"(/q/([a-zA-Z0-9_-]+))", [this](const httplib::Request& req, httplib::Response& res) {
        std::string tok = req.matches[1];
        if (!auth_.is_enabled() || auth_.verify_token(tok)) {
            if (auth_.is_enabled()) {
                res.set_header("Set-Cookie", "landrop_token=" + tok + "; Path=/; SameSite=Lax");
            }
            res.set_redirect("/");
            return;
        }
        res.set_redirect("/");
    });
    server_->Get("/style.css", [](const httplib::Request&, httplib::Response& res) {
        auto v = assets::style_css();
        res.set_content(v.data(), v.size(), "text/css; charset=utf-8");
    });
    server_->Get("/app.js", [](const httplib::Request&, httplib::Response& res) {
        auto v = assets::app_js();
        res.set_content(v.data(), v.size(), "application/javascript; charset=utf-8");
    });

    // Health & auth status
    server_->Get("/api/health", [this](const httplib::Request& req, httplib::Response& res) {
        std::string tok = extract_request_token(req);
        bool authed = !auth_.is_enabled() || auth_.verify_token(tok);
        send_json(res, 200, {
            {"status", "ok"},
            {"version", "1.0.0"},
            {"hostname", get_local_hostname()},
            {"auth_required", auth_.is_enabled()},
            {"authenticated", authed},
            {"default_chunk_size", 4 * 1024 * 1024}
        });
    });

    server_->Post("/api/auth/pin", [this](const httplib::Request& req, httplib::Response& res) {
        try {
            json body = json::parse(req.body);
            std::string pin = body.value("pin", "");
            auto token = auth_.verify_pin_and_issue_token(pin);
            if (!token.has_value()) {
                send_json(res, 403, {{"error", "Invalid PIN"}});
                return;
            }
            res.set_header("Set-Cookie", "landrop_token=" + *token + "; Path=/; SameSite=Lax");
            send_json(res, 200, {{"token", *token}});
        } catch (...) {
            send_json(res, 400, {{"error", "Invalid JSON body"}});
        }
    });

    server_->Post("/api/auth/session", [this](const httplib::Request& req, httplib::Response& res) {
        try {
            json body = json::parse(req.body);
            std::string token = body.value("token", "");
            if (!auth_.verify_token(token)) {
                send_json(res, 401, {{"error", "Invalid token"}});
                return;
            }
            res.set_header("Set-Cookie", "landrop_token=" + token + "; Path=/; SameSite=Lax");
            send_json(res, 200, {{"ok", true}});
        } catch (...) {
            send_json(res, 400, {{"error", "Invalid JSON body"}});
        }
    });

    // Network interfaces & QR SVGs
    server_->Get("/api/network/info", [this, require_auth](const httplib::Request& req, httplib::Response& res) {
        if (!require_auth(req, res)) return;
        uint16_t port = bound_port_.load();
        if (port == 0) port = cfg_.port;
        json arr = json::array();
        for (const auto& nic : list_ipv4_interfaces()) {
            std::string base_url = "http://" + nic.ip + ":" + std::to_string(port);
            std::string qr_url = auth_.is_enabled()
                ? (base_url + "/q/" + auth_.qr_token())
                : base_url;
            arr.push_back({
                {"name", nic.name},
                {"description", nic.description},
                {"ip", nic.ip},
                {"kind", nic_kind_to_string(nic.kind)},
                {"tag", nic.tag},
                {"url", base_url},
                {"qr_url", qr_url},
                {"qr_svg", render_qr_svg(qr_url, 2)}
            });
        }
        send_json(res, 200, {
            {"hostname", get_local_hostname()},
            {"port", port},
            {"auth_required", auth_.is_enabled()},
            {"pin", auth_.is_enabled() ? auth_.pin() : ""},
            {"interfaces", arr}
        });
    });

    // Upload lifecycle endpoints
    server_->Get("/api/uploads", [this, require_auth](const httplib::Request& req, httplib::Response& res) {
        if (!require_auth(req, res)) return;
        json arr = json::array();
        for (const auto& s : upload_store_.list_sessions()) {
            arr.push_back(session_to_json(s));
        }
        send_json(res, 200, {{"uploads", arr}});
    });

    server_->Post("/api/uploads/init", [this, require_auth](const httplib::Request& req, httplib::Response& res) {
        if (!require_auth(req, res)) return;
        try {
            json body = json::parse(req.body);
            std::string rel_path = body.at("relative_path").get<std::string>();
            uint64_t file_size = body.at("file_size").get<uint64_t>();
            int64_t mtime_ms = body.value("mtime_ms", int64_t{0});
            std::string fingerprint = body.value("fingerprint", "");
            uint32_t chunk_size = body.value("chunk_size", uint32_t{0});
            bool overwrite = body.value("overwrite", false);

            UploadSessionInfo info;
            bool resumed = false;
            std::string err;
            auto rc = upload_store_.init_upload(
                rel_path, file_size, mtime_ms, fingerprint, chunk_size, overwrite, info, resumed, err
            );
            if (rc != UploadErrorCode::Ok) {
                send_json(res, upload_err_to_http(rc), {{"error", err}});
                return;
            }
            json out = session_to_json(info);
            out["resumed"] = resumed;
            send_json(res, 200, out);
        } catch (const std::exception& e) {
            send_json(res, 400, {{"error", std::string("Bad init request: ") + e.what()}});
        }
    });

    server_->Get(R"(/api/uploads/([a-zA-Z0-9_-]+)/status)", [this, require_auth](const httplib::Request& req, httplib::Response& res) {
        if (!require_auth(req, res)) return;
        std::string upload_id = req.matches[1];
        UploadSessionInfo info;
        std::string err;
        auto rc = upload_store_.get_session(upload_id, info, err);
        if (rc != UploadErrorCode::Ok) {
            send_json(res, upload_err_to_http(rc), {{"error", err}});
            return;
        }
        send_json(res, 200, session_to_json(info));
    });

    server_->Put(R"(/api/uploads/([a-zA-Z0-9_-]+)/chunks/(\d+))", [this, require_auth](const httplib::Request& req, httplib::Response& res) {
        if (!require_auth(req, res)) return;
        std::string upload_id = req.matches[1];
        uint32_t chunk_index = 0;
        try {
            chunk_index = static_cast<uint32_t>(std::stoul(req.matches[2]));
        } catch (...) {
            send_json(res, 400, {{"error", "Invalid chunk index"}});
            return;
        }
        std::string crc_hdr = req.has_header("X-Chunk-CRC32") ? req.get_header_value("X-Chunk-CRC32") : "";
        std::string err;
        auto rc = upload_store_.write_chunk(
            upload_id,
            chunk_index,
            reinterpret_cast<const uint8_t*>(req.body.data()),
            req.body.size(),
            crc_hdr,
            err
        );
        if (rc != UploadErrorCode::Ok) {
            send_json(res, upload_err_to_http(rc), {{"error", err}});
            return;
        }
        send_json(res, 200, {{"ok", true}, {"chunk_index", chunk_index}});
    });

    server_->Post(R"(/api/uploads/([a-zA-Z0-9_-]+)/complete)", [this, require_auth](const httplib::Request& req, httplib::Response& res) {
        if (!require_auth(req, res)) return;
        std::string upload_id = req.matches[1];
        std::string saved_rel;
        std::filesystem::path saved_abs;
        std::string err;
        auto rc = upload_store_.complete_upload(upload_id, saved_rel, saved_abs, err);
        if (rc != UploadErrorCode::Ok) {
            send_json(res, upload_err_to_http(rc), {{"error", err}});
            return;
        }
        std::error_code ec;
        uint64_t final_sz = std::filesystem::file_size(saved_abs, ec);
        send_json(res, 200, {
            {"ok", true},
            {"saved_path", saved_rel},
            {"size", ec ? uint64_t{0} : final_sz}
        });
    });

    server_->Delete(R"(/api/uploads/([a-zA-Z0-9_-]+))", [this, require_auth](const httplib::Request& req, httplib::Response& res) {
        if (!require_auth(req, res)) return;
        std::string upload_id = req.matches[1];
        std::string err;
        auto rc = upload_store_.delete_session(upload_id, err);
        if (rc != UploadErrorCode::Ok) {
            send_json(res, upload_err_to_http(rc), {{"error", err}});
            return;
        }
        send_json(res, 200, {{"ok", true}});
    });

    // File browsing (shares / inbox)
    server_->Get("/api/files", [this, require_auth](const httplib::Request& req, httplib::Response& res) {
        if (!require_auth(req, res)) return;
        std::string scope = req.has_param("scope") ? req.get_param_value("scope") : "shares";
        std::string path = req.has_param("path") ? req.get_param_value("path") : "";
        bool recursive = req.has_param("recursive") && req.get_param_value("recursive") == "1";

        std::vector<ShareEntry> entries;
        std::string err;
        bool ok = recursive
            ? share_index_.list_files_recursive(scope, path, entries, err)
            : share_index_.list_entries(scope, path, entries, err);
        if (!ok) {
            send_json(res, 404, {{"error", err}});
            return;
        }
        json arr = json::array();
        for (const auto& e : entries) {
            arr.push_back({
                {"name", e.name},
                {"rel_path", e.rel_path},
                {"is_dir", e.is_dir},
                {"size", e.size},
                {"mtime_ms", e.mtime_ms}
            });
        }
        send_json(res, 200, {
            {"scope", scope},
            {"path", path},
            {"entries", arr}
        });
    });

    // Streaming HTTP Range resumable download (integrates cleanly with cpp-httplib's native Range engine)
    auto handle_download = [this, require_auth](const httplib::Request& req, httplib::Response& res, bool head_only) {
        if (!require_auth(req, res)) return;
        std::string scope = req.has_param("scope") ? req.get_param_value("scope") : "shares";
        std::string path = req.has_param("path") ? req.get_param_value("path") : "";

        auto file_opt = share_index_.resolve_file(scope, path);
        if (!file_opt.has_value()) {
            send_json(res, 404, {{"error", "File not found"}});
            return;
        }

        const auto& info = *file_opt;
        res.set_header("Accept-Ranges", "bytes");
        res.set_header("ETag", info.etag);
        res.set_header(
            "Content-Disposition",
            "attachment; filename=\"" + ascii_fallback_filename(info.filename) +
            "\"; filename*=UTF-8''" + url_encode_rfc5987(info.filename)
        );

        // Enforce If-Range against ETag: if mismatched, ignore Range and serve full 200
        if (!req.ranges.empty() && req.has_header("If-Range")) {
            if (req.get_header_value("If-Range") != info.etag) {
                const_cast<httplib::Request&>(req).ranges.clear();
            }
        }

        if (head_only) {
            res.status = 200;
            res.set_header("Content-Length", std::to_string(info.size));
            res.set_header("Content-Type", "application/octet-stream");
            return;
        }

        if (info.size == 0) {
            const_cast<httplib::Request&>(req).ranges.clear();
            res.status = 200;
            res.set_content("", "application/octet-stream");
            return;
        }

        res.status = req.ranges.empty() ? 200 : 206;
        std::filesystem::path abs_path = info.abs_path;
        res.set_content_provider(
            static_cast<std::size_t>(info.size),
            "application/octet-stream",
            [abs_path](std::size_t offset, std::size_t length, httplib::DataSink& sink) -> bool {
                constexpr std::size_t kBufSize = 256 * 1024;
                std::vector<uint8_t> buf(std::min(length, kBufSize));
                std::size_t got = 0;
                std::string err;
                if (!read_file_at(abs_path, static_cast<uint64_t>(offset), buf.data(), buf.size(), got, err)) {
                    return false;
                }
                if (got == 0) return false;
                return sink.write(reinterpret_cast<const char*>(buf.data()), got);
            }
        );
    };

    server_->Get("/api/files/download", [handle_download](const httplib::Request& req, httplib::Response& res) {
        handle_download(req, res, req.method == "HEAD");
    });
}

uint16_t HttpServer::start_async() {
    if (running_.exchange(true)) {
        return bound_port_.load();
    }

    int actual_port = 0;
    if (cfg_.port == 0) {
        actual_port = server_->bind_to_any_port(cfg_.bind_host);
        if (actual_port <= 0) {
            running_.store(false);
            return 0;
        }
    } else {
        if (!server_->bind_to_port(cfg_.bind_host, cfg_.port)) {
            running_.store(false);
            return 0;
        }
        actual_port = cfg_.port;
    }

    bound_port_.store(static_cast<uint16_t>(actual_port));

    if (cfg_.enable_discovery) {
        discovery_ = std::make_unique<DiscoveryResponder>(
            static_cast<uint16_t>(actual_port),
            auth_.is_enabled(),
            cfg_.discovery_port
        );
        discovery_->start();
    }

    server_thread_ = std::thread([this]() {
        server_->listen_after_bind();
    });

    // Wait briefly until server is actively accepting requests
    for (int i = 0; i < 100 && !server_->is_running(); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return bound_port_.load();
}

bool HttpServer::run_blocking() {
    if (running_.exchange(true)) return false;

    int actual_port = 0;
    if (cfg_.port == 0) {
        actual_port = server_->bind_to_any_port(cfg_.bind_host);
        if (actual_port <= 0) {
            running_.store(false);
            return false;
        }
    } else {
        if (!server_->bind_to_port(cfg_.bind_host, cfg_.port)) {
            running_.store(false);
            return false;
        }
        actual_port = cfg_.port;
    }

    bound_port_.store(static_cast<uint16_t>(actual_port));
    if (cfg_.enable_discovery) {
        discovery_ = std::make_unique<DiscoveryResponder>(
            static_cast<uint16_t>(actual_port),
            auth_.is_enabled(),
            cfg_.discovery_port
        );
        discovery_->start();
    }

    bool ok = server_->listen_after_bind();
    if (discovery_) discovery_->stop();
    running_.store(false);
    return ok;
}

void HttpServer::stop() {
    if (!running_.exchange(false)) return;
    if (discovery_) {
        discovery_->stop();
        discovery_.reset();
    }
    if (server_) {
        server_->stop();
    }
    if (server_thread_.joinable()) {
        server_thread_.join();
    }
}

} // namespace landrop
