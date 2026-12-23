#include "client/cli_pull.hpp"
#include "client/cli_push.hpp"
#include "common/fs_utils.hpp"
#include "common/hash.hpp"
#include "core/auth_manager.hpp"
#include "core/share_index.hpp"
#include "core/upload_store.hpp"
#include "server/http_server.hpp"

#include <httplib.h>
#include <nlohmann/json.hpp>

#include <cassert>
#include <filesystem>
#include <iostream>
#include <random>
#include <string>
#include <vector>

using json = nlohmann::json;

namespace {

int g_failures = 0;

#define CHECK(cond, msg)                                                           \
    do {                                                                           \
        if (!(cond)) {                                                             \
            std::cerr << "[FAIL] " << __FILE__ << ":" << __LINE__ << " - " << msg \
                      << "\n";                                                     \
            ++g_failures;                                                          \
            return;                                                                \
        }                                                                          \
    } while (0)

void create_deterministic_file(const std::filesystem::path& path, std::size_t bytes, uint32_t seed) {
    std::mt19937 rng(seed);
    std::vector<uint8_t> data(bytes);
    for (std::size_t i = 0; i < bytes; ++i) {
        data[i] = static_cast<uint8_t>(rng() & 0xFFU);
    }
    std::string err;
    bool ok = landrop::write_file_at(path, 0, data.data(), data.size(), err);
    assert(ok);
}

void test_path_sanitization() {
    CHECK(!landrop::sanitize_relative_path("../secret.txt").has_value(), "Reject leading ..");
    CHECK(!landrop::sanitize_relative_path("a/b/../../c").has_value(), "Reject embedded ..");
    CHECK(!landrop::sanitize_relative_path("C:/Windows/win.ini").has_value(), "Reject drive path");
    CHECK(!landrop::sanitize_relative_path("bad<name>.txt").has_value(), "Reject unsafe char");
    CHECK(!landrop::sanitize_relative_path("").has_value(), "Reject empty");

    auto ok1 = landrop::sanitize_relative_path("/folder\\sub/照片_2026.jpg");
    CHECK(ok1.has_value() && *ok1 == "folder/sub/照片_2026.jpg", "Accept UTF-8 nested path");
    std::cout << "[PASS] test_path_sanitization\n";
}

void test_resumable_upload_restart_and_security(const std::filesystem::path& work) {
    auto inbox = work / "inbox";
    auto src_dir = work / "src";
    auto shared_dir = work / "shared";
    auto pull_out = work / "pull_out";
    std::filesystem::create_directories(inbox);
    std::filesystem::create_directories(src_dir);
    std::filesystem::create_directories(shared_dir);

    // 1.5 MiB test file, chunk size 256 KiB -> 6 chunks
    constexpr std::size_t kFileBytes = 1500 * 1024;
    constexpr uint32_t kChunkSize = 256 * 1024;
    auto payload = src_dir / "test_payload.bin";
    create_deterministic_file(payload, kFileBytes, 20261223U);

    std::string src_sha, err;
    CHECK(landrop::sha256_file_hex(payload, src_sha, err), "Compute source SHA-256");

    // --- Phase 1: Start Server #1, verify auth & web assets, upload 3 of 6 chunks then abort ---
    {
        landrop::AuthManager auth(true, "654321");
        landrop::UploadStoreConfig ucfg;
        ucfg.inbox_dir = inbox;
        ucfg.default_chunk_size = kChunkSize;
        ucfg.disk_reserve_bytes = 1024 * 1024;
        landrop::UploadStore store(ucfg);
        store.load_and_cleanup();
        landrop::ShareIndex shares(inbox);

        landrop::ServerConfig scfg;
        scfg.bind_host = "127.0.0.1";
        scfg.port = 0;
        scfg.enable_discovery = false;
        landrop::HttpServer server(scfg, auth, store, shares);
        uint16_t port = server.start_async();
        CHECK(port > 0, "Server #1 started");

        std::string url = "http://127.0.0.1:" + std::to_string(port);
        httplib::Client cli(url);

        // Verify embedded Web UI served cleanly
        auto idx_res = cli.Get("/");
        CHECK(idx_res && idx_res->status == 200 && idx_res->body.find("LAN-Drop") != std::string::npos, "Embedded index.html");
        auto css_res = cli.Get("/style.css");
        CHECK(css_res && css_res->status == 200 && css_res->body.size() > 100, "Embedded style.css");
        auto js_res = cli.Get("/app.js");
        CHECK(js_res && js_res->status == 200 && js_res->body.find("computeFastFingerprint") != std::string::npos, "Embedded app.js");

        // Verify PIN auth enforcement
        auto unauth = cli.Get("/api/files");
        CHECK(unauth && unauth->status == 401, "Unauthenticated blocked with 401");
        auto bad_pin = cli.Post("/api/auth/pin", R"({"pin":"000000"})", "application/json");
        CHECK(bad_pin && bad_pin->status == 403, "Wrong PIN rejected with 403");
        auto good_pin = cli.Post("/api/auth/pin", R"({"pin":"654321"})", "application/json");
        CHECK(good_pin && good_pin->status == 200, "Valid PIN accepted");
        std::string token = json::parse(good_pin->body).at("token").get<std::string>();

        // Verify network info + QR SVG endpoint
        auto net_res = cli.Get("/api/network/info", {{"X-Auth-Token", token}});
        CHECK(net_res && net_res->status == 200, "Network info accessible");
        auto net_json = json::parse(net_res->body);
        CHECK(net_json.contains("interfaces") && net_json["interfaces"].is_array(), "Interfaces array present");

        // Verify corrupted chunk CRC32 rejection (422)
        auto init_bad = cli.Post(
            "/api/uploads/init",
            {{"X-Auth-Token", token}},
            json{{"relative_path", "corrupt_test.bin"}, {"file_size", 1024}, {"fingerprint", "fp_corrupt"}, {"chunk_size", 65536}}.dump(),
            "application/json"
        );
        CHECK(init_bad && init_bad->status == 200, "Init corrupt test session");
        std::string bad_id = json::parse(init_bad->body).at("upload_id").get<std::string>();
        std::string zeros(1024, '\0');
        auto bad_crc_put = cli.Put(
            "/api/uploads/" + bad_id + "/chunks/0",
            {{"X-Auth-Token", token}, {"X-Chunk-CRC32", "deadbeef"}},
            zeros,
            "application/octet-stream"
        );
        CHECK(bad_crc_put && bad_crc_put->status == 422, "Corrupted CRC32 rejected with 422");

        // Verify DELETE pending session cleans up .part & .meta.json
        auto del_res = cli.Delete("/api/uploads/" + bad_id, {{"X-Auth-Token", token}});
        CHECK(del_res && del_res->status == 200, "Delete pending session");
        CHECK(!std::filesystem::exists(store.temp_dir() / (bad_id + ".part")), ".part removed after delete");
        CHECK(!std::filesystem::exists(store.temp_dir() / (bad_id + ".meta.json")), ".meta.json removed after delete");

        // Partial upload: send ONLY 3 chunks (768 KiB) then abort before complete
        landrop::PushOptions popts;
        popts.server_url = url;
        popts.local_path = payload;
        popts.pin = "654321";
        popts.chunk_size = kChunkSize;
        popts.concurrency = 2;
        popts.quiet = true;
        popts.max_chunks_to_send = 3;

        auto pres = landrop::run_cli_push(popts);
        CHECK(!pres.ok, "Partial push stopped early as expected");
        CHECK(pres.bytes_transferred == 3ULL * kChunkSize, "Exactly 3 chunks transferred before abort");

        server.stop();
    }

    // --- Phase 2: Brand-new Server #2 & UploadStore #2 on same inbox -> Resume remaining 3 chunks ---
    {
        landrop::AuthManager auth(true, "654321");
        landrop::UploadStoreConfig ucfg;
        ucfg.inbox_dir = inbox;
        ucfg.default_chunk_size = kChunkSize;
        ucfg.disk_reserve_bytes = 1024 * 1024;
        landrop::UploadStore store(ucfg);
        store.load_and_cleanup(); // Restores persisted .meta.json from Server #1!

        // Mount shared_dir with a 1.2 MiB file for Range download test
        auto shared_file = shared_dir / "movie_clip.bin";
        constexpr std::size_t kSharedBytes = 1200 * 1024;
        create_deterministic_file(shared_file, kSharedBytes, 99999U);
        std::string shared_sha;
        CHECK(landrop::sha256_file_hex(shared_file, shared_sha, err), "Compute shared file SHA-256");

        landrop::ShareIndex shares(inbox);
        std::string mname;
        CHECK(shares.add_share_path(shared_dir, mname, err), "Mount shared dir");

        landrop::ServerConfig scfg;
        scfg.bind_host = "127.0.0.1";
        scfg.port = 0;
        scfg.enable_discovery = false;
        landrop::HttpServer server(scfg, auth, store, shares);
        uint16_t port = server.start_async();
        CHECK(port > 0, "Server #2 started");
        std::string url = "http://127.0.0.1:" + std::to_string(port);

        // Resume upload after full server restart!
        landrop::PushOptions popts;
        popts.server_url = url;
        popts.local_path = payload;
        popts.pin = "654321";
        popts.chunk_size = kChunkSize;
        popts.concurrency = 4;
        popts.quiet = true;

        auto pres2 = landrop::run_cli_push(popts);
        CHECK(pres2.ok, "Resumed push succeeded: " + pres2.error);
        CHECK(pres2.any_resumed, "Server recognized persisted fingerprint and resumed");
        CHECK(pres2.bytes_transferred == kFileBytes - 3ULL * kChunkSize,
              "Only remaining bytes transferred after server restart");
        CHECK(pres2.last_saved_path == "test_payload.bin", "Saved to expected inbox filename");

        std::string dst_sha;
        CHECK(landrop::sha256_file_hex(inbox / "test_payload.bin", dst_sha, err), "Hash resumed file");
        CHECK(dst_sha == src_sha, "Resumed file SHA-256 matches source bit-for-bit!");
        std::cout << "[PASS] test_resumable_upload_across_server_restart\n";

        // Conflict auto-rename test (overwrite=false -> "test_payload (1).bin")
        auto pres_dup = landrop::run_cli_push(popts);
        CHECK(pres_dup.ok && pres_dup.last_saved_path == "test_payload (1).bin",
              "Duplicate file auto-renamed to test_payload (1).bin");
        std::cout << "[PASS] test_conflict_auto_rename\n";

        // Recursive folder upload with UTF-8 Chinese filename
        auto nested_dir = src_dir / landrop::path_from_utf8("测试目录");
        std::filesystem::create_directories(nested_dir / "sub");
        auto f_cn = nested_dir / "sub" / landrop::path_from_utf8("报告.dat");
        create_deterministic_file(f_cn, 100 * 1024, 777U);
        std::string cn_sha;
        CHECK(landrop::sha256_file_hex(f_cn, cn_sha, err), "Hash nested Chinese file");

        landrop::PushOptions dir_opts = popts;
        dir_opts.local_path = nested_dir;
        auto pres_dir = landrop::run_cli_push(dir_opts);
        CHECK(pres_dir.ok && pres_dir.files_uploaded == 1, "Folder push succeeded");
        std::string rx_cn_sha;
        auto rx_cn_path = inbox / landrop::path_from_utf8("测试目录") / "sub" / landrop::path_from_utf8("报告.dat");
        CHECK(landrop::sha256_file_hex(rx_cn_path, rx_cn_sha, err) && rx_cn_sha == cn_sha,
              "Nested UTF-8 folder file matches SHA-256");
        std::cout << "[PASS] test_recursive_folder_utf8_upload\n";

        // Resumable HTTP Range Download test (stop at 500KB then resume)
        landrop::PullOptions dl_opts;
        dl_opts.server_url = url;
        dl_opts.scope = "shares";
        dl_opts.remote_path = mname + "/movie_clip.bin";
        dl_opts.out_dir = pull_out;
        dl_opts.pin = "654321";
        dl_opts.quiet = true;
        dl_opts.stop_after_bytes = 500 * 1024;

        auto dl1 = landrop::run_cli_pull(dl_opts);
        CHECK(!dl1.ok, "First pull aborted at 500KB as expected");
        CHECK(dl1.bytes_transferred == 500 * 1024, "Transferred exactly 500KB before abort");

        dl_opts.stop_after_bytes = 0;
        auto dl2 = landrop::run_cli_pull(dl_opts);
        CHECK(dl2.ok, "Resumed pull succeeded: " + dl2.error);
        CHECK(dl2.any_resumed, "Pull resumed via HTTP Range + ETag");
        CHECK(dl2.bytes_transferred == kSharedBytes - 500 * 1024,
              "Pull transferred only remaining bytes");

        std::string pulled_sha;
        CHECK(landrop::sha256_file_hex(dl2.last_saved_file, pulled_sha, err), "Hash pulled file");
        CHECK(pulled_sha == shared_sha, "Resumed Range download SHA-256 matches source bit-for-bit!");
        std::cout << "[PASS] test_resumable_range_download\n";

        server.stop();
    }
}

} // namespace

int main() {
    landrop::init_console_utf8();
    auto work = std::filesystem::temp_directory_path() / ("landrop_e2e_" + landrop::random_hex(4));
    std::error_code ec;
    std::filesystem::create_directories(work, ec);

    test_path_sanitization();
    test_resumable_upload_restart_and_security(work);

    std::filesystem::remove_all(work, ec);

    if (g_failures > 0) {
        std::cerr << "\nE2E tests FAILED with " << g_failures << " error(s).\n";
        return 1;
    }
    std::cout << "\nALL LAN-Drop E2E tests PASSED!\n";
    return 0;
}
