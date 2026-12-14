# pzagent-ng — 语言无关的单机测试桥接端（Rust）

新一代 `pzagent` 彻底去除测试框架代码、内置 Python `.venv` 管理与跨 Agent 分布式调度，聚焦为轻量、零运行时依赖、单二进制分发的单机进程桥接与测试机运维端：

- **进程树管控**：基于 [jeremyyang0/pzproc](https://github.com/jeremyyang0/pzproc)（`pzproc-core`），原生提供 Windows Job Object（含 Win7 嵌套 Job 兜底清扫）/ Linux 进程组整树回收、优雅取消与 UTF-8/GBK 实时输出解码。
- **Windows 7 SP1 x64 兼容**：`x86_64-pc-windows-msvc` 构建阶段通过 [build.rs](./build.rs) 自动链接 MIT 协议的 `YY-Thunks v1.2.3` 并锁定 PE 子系统为 `6.01`，零 Win8+/Win10+ 导入符号。
- **契约驱动执行**：严格实现 [jeremyyang0/testx-ng](https://github.com/jeremyyang0/testx-ng) 的 `agent-bridge-v1.yaml`（v1.3.0）与 `open-run-v1.yaml`：
  - 支持 `oneshot` 单机执行与平台原生 `xrun` **`batch_worker` 通用认领循环**（`collect_command` 首机收集 → `/batches:claim` 动态抢占 → 后台 `/batches/{id}/heartbeat` 三层看门狗检测 → `/batches/{id}/settle` 抗崩溃精准定责与无损续跑）。
- **生产级单机运维能力（框架无关）**：
  - **稳定身份与网络自愈**：持久化 `<data_dir>/machine_code`、物理网卡 MAC 采集（过滤 Docker/WSL/隧道虚拟网卡并将面向平台出向网卡置顶）、精准 OS 识别（Win7/Win10/Win11/麒麟/统信UOS）、DHCP IP / 主机名变更自动重注册自愈。
  - **真实资源与屏幕探测**：持久化增量 CPU/内存/磁盘采样；Windows（`GetSystemMetrics` + `OpenInputDesktop`）与 Linux（X11/Wayland + `loginctl`）真实交互屏幕可用性检测。
  - **维护准入闸门**：`GET/POST /api/v1/agent/maintenance`，开启维护后新派发任务返回 `503` 并等待活动操作排空。
  - **远程命令调试**：`POST /api/v1/agent/debug/commands`（基于 `pzproc-core` 流式输出 NDJSON，支持 `/cancel` 进程树中断，与测试执行槽位解耦）。
  - **受控流式文件服务**：`/api/v1/agent/files/{list,download,upload,mkdir}` 与 `DELETE /api/v1/agent/files`，内置系统受保护目录与工作区沙箱校验。
  - **单二进制原子自升级**：`POST /api/v1/agent/self-update`，强制 SHA-256 + PE/ELF 魔数校验，Windows 自动备份 `.old` 原地替换并触发优雅退出交由服务管理器拉起新版。
- **断网容错日志**：内置 SQLite WAL（`rusqlite` bundled）日志缓冲，网络抖动不丢实时日志。
- **TLS 策略**：`reqwest` 采用 `rustls-tls`（禁用 OpenSSL），便于 Windows / Linux x64 / ARM64 离线交叉编译。

## 构建与部署

```bash
# 运行单元与 HTTP 集成测试
cargo test

# 编译 Release 单二进制（Windows 自动兼容 Win7 SP1 x64）
cargo build --release

# 方式一：内置本地配置 + 开机/登录后自启动服务（Windows 交互桌面无黑窗计划任务 / Linux systemd user）
pzagent service install --platform-url http://192.168.1.10:18090 --start
pzagent service status
pzagent service stop
pzagent service restart

# 卸载自启动服务并彻底清理所有临时文件与 runtime（默认保留 workspace；追加 --purge-workspace 可一并删除）
pzagent service uninstall

# 也可通过 config 子命令单独查看/修改配置
pzagent config show
pzagent config set platform_url http://192.168.1.10:18090
pzagent config set workspace_dir /opt/pzagent/workspace

# 方式二：前台运行（兼容多实例环境变量隔离）
PZAGENT_PLATFORM_URL=http://127.0.0.1:18090 \
PZAGENT_MACHINE_CODE=worker-1 \
PZAGENT_API_PORT=19700 \
pzagent run
```

Linux 服务器如无桌面会话需要系统级安装，可在 `service install` / `uninstall` / `start` / `stop` / `status` 中附加 `--system`（写入 `/etc/systemd/system/pzagent.service`）。旧版外置脚本模板仍保留于 [deploy/pzagent.service](./deploy/pzagent.service) 与 [deploy/install-windows-service.ps1](./deploy/install-windows-service.ps1)。
