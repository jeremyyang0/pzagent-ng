# pzagent-ng — 语言无关的单机测试桥接端（Rust）

新一代 `pzagent` 彻底去除测试框架代码、内置 Python `.venv` 管理与跨 Agent 分布式调度，聚焦为轻量、零运行时依赖、单二进制分发的单机进程桥接器：

- **进程树管控**：基于 [jeremyyang0/pzproc](https://github.com/jeremyyang0/pzproc)（`pzproc-core`），原生提供 Windows Job Object / Linux 进程组整树回收、优雅取消与 UTF-8/GBK 实时输出解码。
- **契约驱动**：严格实现 [jeremyyang0/testx-ng](https://github.com/jeremyyang0/testx-ng) 的 `agent-bridge-v1.yaml` 与 `open-run-v1.yaml`（v1.2.0）：
  - 支持 `oneshot` 单机执行与平台原生 `xrun` **`batch_worker` 通用认领循环**（`collect_command` 首机收集 → `/batches:claim` 动态抢占 → 后台 `/batches/{id}/heartbeat` 三层看门狗检测 → `/batches/{id}/settle` 抗崩溃精准定责与无损续跑）。
- **断网容错日志**：内置 SQLite WAL（`rusqlite` bundled）日志缓冲，网络抖动不丢实时日志。
- **TLS 策略**：`reqwest` 采用 `rustls-tls`（禁用 OpenSSL），便于 Windows / Linux x64 / ARM64 离线交叉编译。

## 构建与运行

```bash
# 运行单元测试
cargo test

# 启动本地桥接 Agent
PZAGENT_PLATFORM_URL=http://127.0.0.1:18090 \
PZAGENT_MACHINE_CODE=worker-1 \
PZAGENT_API_PORT=19700 \
cargo run -- run
```

> 若本地同时修改 `pzproc`，可在 `.cargo/config.toml` 中通过 `[patch."https://github.com/jeremyyang0/pzproc.git"]` 指向本地 `../pzproc/crates/pzproc-core`。
