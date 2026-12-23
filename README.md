# LAN-Drop

基于 **C++17** 开发的跨平台局域网与虚拟局域网（Radmin LAN / Tailscale / ZeroTier）文件传输工具，单可执行文件内置响应式 Web UI 与高速 CLI 客户端，支持大文件（> 4GB）分片断点续传。

## 核心特性

- **同局域网电脑 ↔ 手机互传**：电脑运行 `landrop` 后，手机连同一 Wi-Fi 扫描终端二维码即可在浏览器里上传/下载文件（零安装、Android/iOS 通吃，非 HTTPS 局域网环境同样支持分片校验与断点续传）。
- **Radmin LAN 等虚拟局域网直连**：自动枚举并分类展示物理局域网 IP 与虚拟网卡 IP（如 Radmin LAN `26.x.x.x`），支持直接通过浏览器或 CLI 输入 IP 互传。
- **真正可靠的断点续传**：
  - **上传**：4 MiB 固定分片 + 快速指纹（路径/大小/修改时间/首尾 64KB 采样 SHA-256）+ 分片 CRC32 校验 + 64 位偏移定位写入 `.part` 与原子持久化 `.meta.json`，支持**服务端重启后继续续传**。
  - **下载**：标准 HTTP `Range` + `ETag` + `If-Range` 流式断点下载，原生兼容手机浏览器下载器、下载管理工具以及本程序 `pull` 命令。
- **文件夹与冲突保护**：支持文件夹上传（保留目录树、严格防路径穿越）、共享目录树浏览、同名自动编号重命名（CLI 支持 `--overwrite`）、未完成断点残留 7 天自动清理与网页手动删除、磁盘剩余空间保护。
- **轻量安全鉴权**：启动随机生成 6 位 PIN，扫码自动携带 Token 免输；也支持 `--pin` 固定或 `--no-pin` 关闭。

## 构建方法

仅需 **CMake 3.16+** 与 **C++17 编译器**（无需 Node.js，前端 Web UI 会在构建期自动内嵌进二进制）：

### Windows (MinGW64)

```powershell
cmake -S . -B build -G "MinGW Makefiles" -DCMAKE_BUILD_TYPE=Release
cmake --build build -j 8
```

编译完成后产出独立无外部 DLL 依赖的 `build/landrop.exe`，并可运行自动化端到端测试：

```powershell
.\build\landrop_tests.exe
```

### Linux / macOS

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
./build/landrop_tests
```

## 快速使用

### 1. 启动双向收发服务（电脑端）

直接双击 `landrop.exe`，或在终端中指定共享目录：

```bash
landrop serve --port 8080 --inbox ./lan_inbox --share D:/Movies --share D:/Docs
```

启动后终端会打印：
- 本机所有分类后的连接地址（区分 `[Wi-Fi LAN]` / `[Ethernet / LAN]` 与 `[Radmin LAN]`）
- 6 位访问码（PIN）
- 手机扫码直连二维码（已自动附带认证 Token，免输 PIN）

> **Windows 防火墙提示**：首次运行时请在 Windows Defender 防火墙弹窗中勾选允许「专用网络」放行端口（默认 `8080`），或手动放行 `landrop.exe`。

### 2. 电脑间高速推送 / 拉取（含 Radmin LAN）

```bash
# 多线程分片断点上传单个文件或整个文件夹
landrop push D:/BigVideo.mkv http://26.12.34.56:8080 --pin 482913 --concurrency 4
landrop push D:/ProjectFolder http://192.168.1.10:8080 --pin 482913

# HTTP Range 断点下载单个共享文件或整个共享目录
landrop pull http://26.12.34.56:8080 Movies/BigVideo.mkv --out ./downloads --pin 482913
landrop pull http://192.168.1.10:8080 --scope inbox --out ./downloads --pin 482913

# 扫描物理局域网内在线的 LAN-Drop 节点
landrop discover
```
