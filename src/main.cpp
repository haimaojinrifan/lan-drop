#include "client/cli_pull.hpp"
#include "client/cli_push.hpp"
#include "common/fs_utils.hpp"
#include "common/net_utils.hpp"
#include "core/auth_manager.hpp"
#include "core/discovery.hpp"
#include "core/share_index.hpp"
#include "core/upload_store.hpp"
#include "server/http_server.hpp"
#include "server/qr_terminal.hpp"

#include <csignal>
#include <iostream>
#include <string>
#include <vector>

namespace {

landrop::HttpServer* g_active_server = nullptr;
std::atomic<bool> g_stop_requested{false};

void on_sigint(int) {
    g_stop_requested.store(true);
    if (g_active_server) g_active_server->stop();
}

void print_usage() {
    std::cout <<
R"(LAN-Drop v1.0.0 - 局域网与 Radmin LAN 高速断点续传工具 (C++17)

用法:
  landrop [serve] [选项]                       启动双向收发服务端 (内置 Web UI + 二维码)
  landrop push <本地文件/目录> <服务器URL> [选项]  电脑端多线程分片断点上传
  landrop pull <服务器URL> [远程路径] [选项]     电脑端 HTTP Range 断点下载
  landrop discover [--timeout 1500]            扫描当前局域网内的在线节点

serve 选项:
  --port <端口>          HTTP 监听端口 (默认: 8080)
  --bind <IP>            绑定网卡 IP (默认: 0.0.0.0)
  --inbox <目录>         上传文件接收目录 (默认: ./lan_inbox)
  --share <路径>         共享本地文件或目录 (可多次指定，默认: ./lan_share)
  --pin <访问码>         指定固定 PIN 码 (默认自动随机生成 6 位)
  --no-pin               关闭访问码鉴权 (仅建议纯私密局域网使用)
  --ttl-days <天数>      未完成断点临时文件保留天数 (默认: 7)
  --no-discovery         关闭 UDP 局域网发现广播应答

push 选项:
  --pin <访问码>         服务端 6 位 PIN 码
  --token <Token>        直接传入认证 Token
  --concurrency <N>      分片并发上传线程数 (默认: 4)
  --chunk-mb <MB>        分片大小 MB (默认: 4)
  --overwrite            服务端同名文件直接覆盖 (默认自动编号重命名)

pull 选项:
  --scope <shares|inbox> 下载来源作用域 (默认: shares)
  --out <目录>           本地保存目录 (默认: ./downloads)
  --pin <访问码>         服务端 6 位 PIN 码
  --token <Token>        直接传入认证 Token
  --overwrite            本地同名文件直接覆盖 (默认自动编号重命名)

示例:
  landrop serve --port 8080 --share D:/Movies --share D:/Docs
  landrop push D:/BigVideo.mkv http://26.12.34.56:8080 --pin 482913
  landrop pull http://26.12.34.56:8080 Movies/BigVideo.mkv --out ./downloads --pin 482913
)";
}

} // namespace

static int run_serve_command(const std::vector<std::string>& args) {
    landrop::ServerConfig srv_cfg;
    landrop::UploadStoreConfig store_cfg;
    store_cfg.inbox_dir = landrop::path_from_utf8("./lan_inbox");

    bool auth_enabled = true;
    std::string custom_pin;
    std::vector<std::string> share_paths;

    for (std::size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i];
        auto need_val = [&](const std::string& flag) -> std::string {
            if (i + 1 >= args.size()) {
                std::cerr << "缺少参数值: " << flag << "\n";
                std::exit(2);
            }
            return args[++i];
        };
        if (a == "--port" || a == "-p") {
            srv_cfg.port = static_cast<uint16_t>(std::stoul(need_val(a)));
        } else if (a == "--bind") {
            srv_cfg.bind_host = need_val(a);
        } else if (a == "--inbox") {
            store_cfg.inbox_dir = landrop::path_from_utf8(need_val(a));
        } else if (a == "--share" || a == "-s") {
            share_paths.push_back(need_val(a));
        } else if (a == "--pin") {
            custom_pin = need_val(a);
            auth_enabled = true;
        } else if (a == "--no-pin") {
            auth_enabled = false;
        } else if (a == "--ttl-days") {
            store_cfg.ttl_days = std::stoi(need_val(a));
        } else if (a == "--no-discovery") {
            srv_cfg.enable_discovery = false;
        } else if (a == "-h" || a == "--help") {
            print_usage();
            return 0;
        } else {
            std::cerr << "未知参数: " << a << "\n";
            return 2;
        }
    }

    std::error_code ec;
    std::filesystem::create_directories(store_cfg.inbox_dir, ec);

    landrop::AuthManager auth(auth_enabled, custom_pin);
    landrop::UploadStore store(store_cfg);
    store.load_and_cleanup();

    landrop::ShareIndex share_index(store_cfg.inbox_dir);
    if (share_paths.empty()) {
        auto default_share = landrop::path_from_utf8("./lan_share");
        std::filesystem::create_directories(default_share, ec);
        share_paths.push_back("./lan_share");
    }

    std::vector<std::string> mounted_names;
    for (const auto& sp : share_paths) {
        std::string mname;
        std::string err;
        if (share_index.add_share_path(landrop::path_from_utf8(sp), mname, err)) {
            mounted_names.push_back(mname + " -> " + sp);
        } else {
            std::cerr << "[警告] 忽略共享路径: " << err << "\n";
        }
    }

    g_stop_requested.store(false);
    landrop::HttpServer server(srv_cfg, auth, store, share_index);
    g_active_server = &server;
    std::signal(SIGINT, on_sigint);
    std::signal(SIGTERM, on_sigint);

    uint16_t port = server.start_async();
    if (port == 0) {
        std::cerr << "错误: 无法监听 " << srv_cfg.bind_host << ":" << srv_cfg.port
                  << "（端口可能被占用）\n";
        g_active_server = nullptr;
        return 1;
    }

    auto nics = landrop::list_ipv4_interfaces();
    std::string primary_qr_url;
    std::string primary_label;
    for (const auto& nic : nics) {
        std::string url = "http://" + nic.ip + ":" + std::to_string(port);
        if (primary_qr_url.empty() && nic.kind == landrop::NicKind::PhysicalLan) {
            primary_qr_url = auth.is_enabled() ? (url + "/q/" + auth.qr_token()) : url;
            primary_label = nic.tag + " · " + url;
        }
    }
    if (primary_qr_url.empty() && !nics.empty()) {
        std::string url = "http://" + nics[0].ip + ":" + std::to_string(port);
        primary_qr_url = auth.is_enabled() ? (url + "/q/" + auth.qr_token()) : url;
        primary_label = nics[0].tag + " · " + url;
    }

    std::vector<std::string> info_lines;
    info_lines.push_back("====================================================");
    info_lines.push_back("  LAN-Drop 局域网互传  |  主机: " + landrop::get_local_hostname());
    info_lines.push_back("====================================================");
    if (auth.is_enabled()) {
        info_lines.push_back("  >>> 访问码 (PIN) :  " + auth.pin() + "  <<<");
        info_lines.push_back("  (手机扫码免输，手动输 IP 时填此码)");
    } else {
        info_lines.push_back("  >>> 访问码 (PIN) :  已关闭 (--no-pin)");
    }
    info_lines.push_back("----------------------------------------------------");
    info_lines.push_back("  可用连接地址:");
    for (const auto& nic : nics) {
        if (nic.kind == landrop::NicKind::Other) continue;
        std::string url = "http://" + nic.ip + ":" + std::to_string(port);
        info_lines.push_back("    [" + nic.tag + "] " + url);
    }
    std::string local_direct = "http://127.0.0.1:" + std::to_string(port) +
                               (auth.is_enabled() ? ("/q/" + auth.qr_token()) : "");
    info_lines.push_back("    [本机免密] " + local_direct);
    info_lines.push_back("----------------------------------------------------");
    info_lines.push_back("  接收目录: " + landrop::path_to_utf8(std::filesystem::weakly_canonical(store_cfg.inbox_dir, ec)));
    for (const auto& m : mounted_names) {
        info_lines.push_back("  共享目录: " + m);
    }
    info_lines.push_back("====================================================");
    info_lines.push_back("  按 Ctrl+C 停止服务...");

    int term_w = landrop::get_console_width();
    if (!primary_qr_url.empty()) {
        auto qr = landrop::render_qr_terminal_lines(primary_qr_url, 1);
        std::cout << "  手机扫码直连 (" << primary_label << ")\n";
        if (term_w >= qr.visible_width + 56) {
            std::size_t total_rows = std::max(qr.lines.size(), info_lines.size());
            std::size_t info_top_pad = (qr.lines.size() > info_lines.size())
                ? (qr.lines.size() - info_lines.size()) / 2
                : 0;
            std::string empty_qr(static_cast<std::size_t>(qr.visible_width), ' ');
            for (std::size_t r = 0; r < total_rows; ++r) {
                std::cout << "  " << (r < qr.lines.size() ? qr.lines[r] : empty_qr);
                if (r >= info_top_pad && (r - info_top_pad) < info_lines.size()) {
                    std::cout << "   " << info_lines[r - info_top_pad];
                }
                std::cout << "\n";
            }
        } else {
            for (const auto& l : qr.lines) {
                std::cout << "  " << l << "\n";
            }
            for (const auto& l : info_lines) {
                std::cout << l << "\n";
            }
        }
    } else {
        for (const auto& l : info_lines) {
            std::cout << l << "\n";
        }
    }
    std::cout << std::flush;

    while (!g_stop_requested.load()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(150));
    }

    server.stop();
    g_active_server = nullptr;
    std::cout << "\nLAN-Drop 服务已安全退出。\n";
    return 0;
}

int main(int argc, char* argv[]) {
    landrop::init_console_utf8();

    if (argc <= 1) {
        return run_serve_command({});
    }

    std::string cmd = argv[1];
    std::vector<std::string> rest;
    for (int i = 2; i < argc; ++i) rest.emplace_back(argv[i]);

    if (cmd == "-h" || cmd == "--help" || cmd == "help") {
        print_usage();
        return 0;
    }
    if (cmd == "serve") {
        return run_serve_command(rest);
    }
    if (cmd.rfind("--", 0) == 0 || cmd.rfind("-", 0) == 0) {
        rest.insert(rest.begin(), cmd);
        return run_serve_command(rest);
    }
    if (cmd == "discover") {
        int timeout_ms = 1500;
        for (std::size_t i = 0; i < rest.size(); ++i) {
            if (rest[i] == "--timeout" && i + 1 < rest.size()) {
                timeout_ms = std::stoi(rest[++i]);
            }
        }
        std::cout << "正在扫描局域网内的 LAN-Drop 节点 (" << timeout_ms << "ms)...\n";
        auto peers = landrop::discover_lan_peers(timeout_ms);
        if (peers.empty()) {
            std::cout << "未发现局域网节点。（如通过 Radmin LAN 连接，请直接填写对方 26.x.x.x IP）\n";
            return 0;
        }
        for (const auto& p : peers) {
            std::cout << "  - http://" << p.ip << ":" << p.http_port
                      << "  [" << p.hostname << "]"
                      << (p.auth_required ? " (需要 PIN)" : " (免鉴权)") << "\n";
        }
        return 0;
    }
    if (cmd == "push") {
        if (rest.size() < 2) {
            std::cerr << "用法: landrop push <本地文件/目录> <服务器URL> [--pin PIN] [--concurrency 4] [--overwrite]\n";
            return 2;
        }
        landrop::PushOptions opts;
        opts.local_path = landrop::path_from_utf8(rest[0]);
        opts.server_url = rest[1];
        for (std::size_t i = 2; i < rest.size(); ++i) {
            const std::string& a = rest[i];
            if (a == "--pin" && i + 1 < rest.size()) opts.pin = rest[++i];
            else if (a == "--token" && i + 1 < rest.size()) opts.token = rest[++i];
            else if (a == "--concurrency" && i + 1 < rest.size()) opts.concurrency = std::stoi(rest[++i]);
            else if (a == "--chunk-mb" && i + 1 < rest.size()) {
                opts.chunk_size = static_cast<uint32_t>(std::stoul(rest[++i])) * 1024U * 1024U;
            }
            else if (a == "--overwrite") opts.overwrite = true;
            else if (a == "--quiet") opts.quiet = true;
        }
        auto res = landrop::run_cli_push(opts);
        if (!res.ok) {
            std::cerr << "上传失败: " << res.error << "\n";
            return 1;
        }
        std::cout << "全部完成: 上传 " << res.files_uploaded << " 个文件，本次传输 "
                  << landrop::format_bytes(res.bytes_transferred) << "\n";
        return 0;
    }
    if (cmd == "pull") {
        if (rest.empty()) {
            std::cerr << "用法: landrop pull <服务器URL> [远程路径] [--scope shares|inbox] [--out ./downloads] [--pin PIN]\n";
            return 2;
        }
        landrop::PullOptions opts;
        opts.server_url = rest[0];
        std::size_t idx = 1;
        if (idx < rest.size() && !rest[idx].empty() && rest[idx][0] != '-') {
            opts.remote_path = rest[idx++];
        }
        for (; idx < rest.size(); ++idx) {
            const std::string& a = rest[idx];
            if (a == "--scope" && idx + 1 < rest.size()) opts.scope = rest[++idx];
            else if (a == "--out" && idx + 1 < rest.size()) opts.out_dir = landrop::path_from_utf8(rest[++idx]);
            else if (a == "--pin" && idx + 1 < rest.size()) opts.pin = rest[++idx];
            else if (a == "--token" && idx + 1 < rest.size()) opts.token = rest[++idx];
            else if (a == "--overwrite") opts.overwrite = true;
            else if (a == "--quiet") opts.quiet = true;
        }
        auto res = landrop::run_cli_pull(opts);
        if (!res.ok) {
            std::cerr << "下载失败: " << res.error << "\n";
            return 1;
        }
        std::cout << "全部完成: 下载 " << res.files_downloaded << " 个文件，本次传输 "
                  << landrop::format_bytes(res.bytes_transferred) << "\n";
        return 0;
    }

    std::cerr << "未知子命令: " << cmd << "\n";
    print_usage();
    return 2;
}
