# fp-super-lfs

**代码留在 GitHub，Git LFS 大文件直连你自己的阿里云 OSS —— 国内拉取提速 12 倍，彻底停掉 GitHub LFS 流量包，私有库成员零配置 `git pull`。**

---

## 为什么换掉原生 GitHub LFS？（实测对比）

> **同一仓库、同一网络、同一条 `git lfs fetch`：`3 分 10 秒 → 15.5 秒`，平均带宽从 `1.12 MB/s` 暴涨到 `13.70 MB/s` —— 综合提速 12.2×（大文件 15.8×），省掉 92% 等待时间，直接把 GitHub LFS 流量包砍成 0。**

*测试基准：真实生产仓库（约 50,000 个 LFS 对象 / 20.8 GB），国内网络、同条件冷缓存、原生 `git lfs fetch`（默认 8 并发）。*

| 对比维度 | 传统 GitHub LFS | `fp-super-lfs`（阿里云 OSS） | 实际差距 |
| :--- | :--- | :--- | :--- |
| **大文件拉取**（27 文件 / 87 MB） | `81.9s` / `1.06 MB/s` | **`5.2s` / `16.82 MB/s`** | **快 15.8×** |
| **密集小文件拉取**（897 文件 / 126 MB） | `108.3s` / `1.16 MB/s` | **`10.4s` / `12.13 MB/s`** | **快 10.4×** |
| **总耗时 / 带宽对比**（924 文件 / 213 MB） | **`190.1s`（3 分 10 秒） / `1.12 MB/s`** | **`15.5s` / `13.70 MB/s`** | **快 12.2×，省 92% 等待时间** |
| **20 GB 新人克隆估算** | 约 5 小时（易断连重试） | **约 20–30 分钟满速直下** | **省出半天** |
| **存储与流量费用** | Data Pack `$5 / 50 GB/月`，超额**直接锁库** | OSS 存储 ~¥0.12/GB·月，按量计费**不锁库** | **降本一个量级** |
| **团队使用体验** | 国内慢、常需代理、时刻盯配额 | 私有库**零配置 / 零弹窗**；离职踢人**自动换钥** | **成员零感知** |
| **服务端带宽占用** | — | Rust 单二进制几 MB 内存，**大文件流量零中转** | **128 MB 扛百人** |

---

## 1. 这个项目解决什么问题

- **提速 + 降本**：Git 代码继续留在 GitHub，只把体积大、下载慢、流量贵的 LFS 二进制对象切到你自己的阿里云私有 OSS，国内直连满速且不再被 GitHub LFS 流量包锁库。
- **流量零中转**：服务端只处理几十 KB 的 Git LFS Batch JSON 与鉴权，签发阿里云 **OSS V4 预签名链接**后由开发机 / CI 直接与 OSS 并发传输，**不占服务器公网带宽**。
- **开箱迁移 + 多仓复用**：内置高并发校验迁移器（`migrate`，自动去重 + SHA-256 校验），一套部署即可同时服务整个组织下的多个仓库。

```text
Git LFS Client ──(1. 几十 KB Batch JSON)──▶ fp-super-lfs (Rust：鉴权 + 签名)
               ◀──(2. OSS V4 预签名 URL)───┘
               ══(3. 满速直连上传/下载，零中转)══▶ 阿里云 OSS (私有 Bucket)
```

---

## 2. 需要什么环境

开始前，只需准备好以下 4 项（部署、搬迁、验证全部可交给 AI Agent）：

| 准备项 | 最低要求 |
| :--- | :--- |
| **Linux 服务器** | 支持 Docker；建议与 OSS 同地域（服务端 `HEAD` 去重走阿里云内网免费且 ~2ms），128 MB 内存即可 |
| **HTTPS 域名** | 已解析到服务器并可配置 Nginx 反代 `443 → 8080`（模板见 [nginx/git-lfs-oss.conf.example](nginx/git-lfs-oss.conf.example)） |
| **阿里云 OSS** | 1 个**私有 Bucket** + 1 组**最小权限 RAM AccessKey**（仅 `GetObject` / `PutObject` / `ListObjects`，**严禁授予 `DeleteObject`**） |
| **GitHub 权限** | 根据下方所选鉴权模式准备对应 GitHub Token |

### 鉴权模式选型（三选一）

| 模式 | 适用场景 | 成员体验 | 服务端额外要求 |
| :--- | :--- | :--- | :--- |
| **私有库路径密钥 + 自动轮换（推荐）** | 私有仓库团队协作 | 仅走 443，**零配置、零弹窗**直接 `git pull`；GitHub 移出成员后自动换钥并同步全分支 `.lfsconfig` | 1 个有目标仓库读写权限的 GitHub Token（用于自动轮换） |
| **纯 HTTPS（PAT）** | 公开 / 私有通用，不开 2222 端口 | 首次拉取填一次 GitHub 用户名 + PAT，系统 GCM 自动记住 | 无需服务端 GitHub Token |
| **内建 SSH 自动复用** | 团队全员已配 GitHub SSH 密钥 | 复用 GitHub SSH 公钥免密拉取，无密钥自动回退 HTTPS 弹窗 | 放行 TCP `2222` + 1 个只读 Token（`read:org` + `repo`） |

---

## 3. Agent 操作指引

本仓库面向 AI Coding Agent 自动化落地设计：完整部署、迁移、验证与脱敏 SOP 均已写入 **[AGENTS.md](AGENTS.md)**，全量环境变量说明见 **[.env.example](.env.example)**。

### 给用户：复制下面提示词直接发给你的 Agent

替换占位信息后发给 Cindy / Claude Code / Codex 等具备 SSH 与 Git 能力的 Agent 即可：

```text
请阅读 https://github.com/fpgames/fp-super-lfs 的 AGENTS.md 和 .env.example，帮我部署服务并将目标仓库的历史 LFS 迁移到阿里云 OSS：
- 目标仓库：<owner/repo>（私有库，采用推荐的「路径密钥 + 离职自动轮换」模式）
- 部署服务器：<SSH 主机别名或 IP>
- LFS 域名：https://<lfs.example.com>
- 阿里云 OSS：Bucket=<your-lfs-bucket>，Region=<cn-shanghai>（RAM AK/SK 与 GitHub Token 仅写入宿主机 0600 权限的 .env，严禁提交进任何仓库）
要求：先完成服务健康检查、全量迁移历史 LFS 对象并核对 missing == 0，输出迁移前后拉取测速对比；经我确认后再提交目标仓库的 .lfsconfig。
```

### 给 Agent：标准执行顺序（详情见 [AGENTS.md](AGENTS.md)）

1. **先读规范**：阅读 [AGENTS.md](AGENTS.md) 与 [.env.example](.env.example)，严守脱敏边界（禁止任何真实密钥、域名、IP、Bucket 进仓库或日志）。
2. **部署与自检**：在宿主机仓库外建 `0600` `.env` → `docker compose up -d --build` → 校验 `/healthz` 与 `git-lfs-oss verify-oss --write-test` → 按 [nginx/git-lfs-oss.conf.example](nginx/git-lfs-oss.conf.example) 配 HTTPS（对 `/k/` 关闭 `access_log`）。
3. **基准测速与全量搬迁**：在临时目录测原 GitHub LFS 拉取速度 → `git clone --mirror` 拉全历史对象 → `git-lfs-oss migrate` 并发搬迁到 OSS 并对账确认 `missing == 0`。
4. **端到端验证**：实测读写、越权拦截（401 / 403）、CI 拉取与迁移后速度，输出前后对比报告。
5. **灰度切换**：用户确认后，再将 `.lfsconfig` 合并至目标仓库。

---

## 参考与开发

- **配置模板 / 反代模板 / 完整 SOP 与排错**：[.env.example](.env.example) · [nginx/git-lfs-oss.conf.example](nginx/git-lfs-oss.conf.example) · [AGENTS.md](AGENTS.md)
- **本地验证**：`cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings && cargo test --all-targets`
- **License**：[MIT](LICENSE)
