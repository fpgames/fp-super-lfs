# AGENTS.md

本文件面向在本仓库中协作的 AI Coding Agent 与自动化运维工具，定义开发规范、安全脱敏边界以及接入/部署/迁移的标准作业流程（SOP）。

---

## 1. 仓库定位与架构边界

`fp-super-lfs`（CLI 二进制与默认容器名 `git-lfs-oss`）是一个**公开开源（Public）**的通用 Git LFS Batch API 服务端与迁移工具，基于 Rust (`tokio` + `axum` + `rustls`) 构建，后端对接阿里云 OSS（V4 `OSS4-HMAC-SHA256` 预签名直传）。

核心不变量：
- **数据面零中转**：服务端只处理 JSON 元数据与鉴权，绝不代理二进制大文件流。
- **鉴权双模式与安全边界（均仅走 HTTPS 443 端口）**：
  - **私有库路径密钥模式（`REPO_PATH_TOKENS`，推荐私有库日常协作）**：提供 `/k/{path_token}/{owner}/{repo}/...` 路由，按 `owner/repo` 严格隔离与常数时间比对；Rust `TraceLayer` 与 Nginx 均对 `/k/` 路径脱敏/免记访问日志，绝不落盘明文密钥，仅限私有仓库使用；可选开启 `AUTO_ROTATE_REPOS` 在协作者移出时自动换钥并同步全分支 `.lfsconfig`。
  - **纯 HTTPS 模式（GitHub PAT / Actions `GITHUB_TOKEN`，可选公开库匿名读 + Fork Staging）**：面向 CI、公开仓库或按人隔离只读/写入权限场景；内存中仅以 `SHA-256(token):owner/repo` 作 `moka` 缓存键，不保存明文 Token。公开仓库可通过 `PUBLIC_READ_REPOS=your-org/public-repo` 显式放行匿名 `download`（零配置 `git clone`），`upload` 与 `/locks/verify` 仍强制校验 GitHub `push` 权限，且启动期禁止与 `REPO_PATH_TOKENS`/`AUTO_ROTATE_REPOS` 重叠。若同时配置 `PUBLIC_FORK_STAGING_REPOS=your-org/public-repo`，无 `push` 权限但拥有目标仓库公开 Fork 的外部贡献者可将 LFS 对象上传至按人隔离的暂存前缀 `<prefix>/_staging/<owner>/<repo>/<aa>/<bb>/<oid>/<github_user_id>`（受单文件大小与 24h 配额约束）；匿名下载严格不读暂存区，维护者可本地预览并通过 `POST /{owner}/{repo}/staging/status` 与 `/staging/promote`（流式校验完整 SHA-256 后 OSS 内网 `CopyObject` 转正）安全入库。
- **无状态与极简容器**：不引入数据库；容器以非 root 用户（UID 10001）、`read_only: true`、`cap_drop: ALL` 运行，仅 `/data` 挂载持久化卷保存自动轮换状态（`path_token_rotation.json`）。
- **单二进制多子命令**：`serve` / `migrate` / `verify-oss` / `healthcheck`。

---

## 2. 严格安全与脱敏铁律（Public 开源必守）

在提交任何代码、测试、文档、配置文件、Issue 模板或 Commit Message 之前，**必须遵守以下红线**：

1. **禁止提交任何真实环境信息**：
   - 不得出现真实域名、服务器公网/内网 IP、SSH 主机别名。
   - 不得出现任何真实私有项目名、内部业务名称、账号 ID、Bucket 名称、RAM 用户名或真实 GitHub 成员名。
   - 不得出现任何 AccessKey ID / AccessKey Secret / GitHub Token / 路径密钥。
2. **所有示例与文档必须使用标准占位符**：
   - 域名：`lfs.example.com`
   - 组织与仓库：`your-org/your-repo`、`example-org/demo`
   - Bucket：`your-lfs-bucket`、`example-bucket`
   - 凭据：`REPLACE_WITH_YOUR_ACCESS_KEY_ID`、`REPLACE_WITH_YOUR_ACCESS_KEY_SECRET`、`REPLACE_WITH_REPO_WRITE_GITHUB_TOKEN`
3. **推送前自检**：确认工作区与提交历史不含 `.env`、云厂商 AccessKey、GitHub Token、私钥文件及私有环境标识。

---

## 3. 代码结构与修改规范

| 文件 | 职责 |
| :--- | :--- |
| `src/main.rs` | CLI 入口，运行 HTTP 服务、自动轮换后台任务与优雅停机信号 |
| `src/config.rs` | 环境变量加载（HTTP / OSS / Auth / AutoRotate）与启动期严格校验 |
| `src/oss.rs` | 阿里云 OSS V4 (`OSS4-HMAC-SHA256`) 预签名算法与异步 `HEAD/PUT/GET/ListObjectsV2` 客户端 |
| `src/auth.rs` | HTTP Basic/Bearer 提取、白名单校验、GitHub API 权限校验、动态路径密钥表与 `moka` 缓存 |
| `src/rotate.rs` | 私有库协作者移出检测、64 位随机路径密钥自动轮换、全分支 `.lfsconfig` 自动同步与 `/data` 原子状态持久化 |
| `src/lfs.rs` | Axum 路由（`/{owner}/{repo}/objects/batch`、`/k/{token}/{owner}/{repo}/objects/batch`、`/staging/status`、`/staging/promote`、`/locks/verify`、`/verify`、`/healthz`）与 LFS 协议响应 |
| `src/staging.rs` | 公开库 Fork 暂存区按用户 24 小时滚动窗口配额追踪（内存上限有界，适配小内存容器） |
| `src/migrate.rs` | 本地对象目录扫描、SHA-256 校验、OSS 列举去重与流式高并发上传 |
| `src/error.rs` | 统一错误类型与 `application/vnd.git-lfs+json` 错误响应（401 自动携带 `WWW-Authenticate`） |

改动代码后的强制验证清单：
```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

---

## 4. Agent 自动化部署与新项目接入 SOP

当用户要求“为某个 GitHub 仓库部署/接入 `fp-super-lfs` 并完成迁移”时，按以下严格顺序执行：

### 步骤 0：前置核对（阿里云 OSS 与 RAM 最小权限）
- **OSS Bucket**：建议与部署服务器同地域（如 `cn-shanghai`），存储类型标准存储、本地冗余（LRS）、读写权限**私有**（保持阻止公共访问开启）、关闭版本控制。
- **最小权限 RAM 策略**（推荐在阿里云 ECS 上绑定专用**实例 RAM 角色**走 STS 零静态 AK/SK；非 ECS 环境使用独立最小权限 RAM 用户 AK/SK。生产对象前缀严禁授予 `oss:DeleteObject` 或使用主账号 AK；`HeadObject` 已包含在 `oss:GetObject` 中。若开启 `PUBLIC_FORK_STAGING_REPOS`，请为 `<prefix>/_staging/` 配置 OSS 生命周期自动过期规则如 14 天，并可按需仅对 `acs:oss:*:*:your-lfs-bucket/lfs/_staging/*` 授予 `oss:DeleteObject` 以支持转正后即时清理）：
  ```json
  {
    "Version": "1",
    "Statement": [
      {
        "Effect": "Allow",
        "Action": ["oss:GetObject", "oss:PutObject", "oss:ListObjects"],
        "Resource": [
          "acs:oss:*:*:your-lfs-bucket",
          "acs:oss:*:*:your-lfs-bucket/*"
        ]
      }
    ]
  }
  ```

### 步骤 1：部署与健康检查
1. 在目标宿主机创建权限 `0600` 的 `.env`（位于 Git 仓库外，参考 `.env.example`），填入真实 `OSS_*`、`ALLOWED_ORGS`、`LFS_PUBLIC_URL` 并持久化挂载 `/data` 卷：
   - **阿里云 ECS 实例 RAM 角色（推荐，零 AK/SK）**：为 ECS 绑定上述最小权限角色后，不设置 `OSS_ACCESS_KEY_ID` / `OSS_ACCESS_KEY_SECRET`（或显式设 `OSS_AUTH_MODE=ecs_ram_role`，多角色时指定 `OSS_ECS_RAM_ROLE`），服务通过 IMDSv2 自动获取并刷新 STS 凭据，在 OSS V4 预签名中携带 `x-oss-security-token`。若容器以 Docker bridge 模式运行且 ECS 开启强制 IMDSv2，需将实例元数据 `HttpPutResponseHopLimit` 设为 `>= 2`。
   - **私有库路径密钥 + 自动轮换（推荐私有库）**：生成 64 位随机 hex 密钥填入 `REPO_PATH_TOKENS=your-org/your-repo:<64位hex>`；同时配置 `AUTO_ROTATE_REPOS=your-org/your-repo` 与具备目标仓库写权限的 `AUTO_ROTATE_GITHUB_TOKEN`（Fine-grained PAT 需 `Contents: Read and write`、`Administration: Read-only`，PR 轮换另需 `Pull requests: Read and write`），状态持久化在 `/data/path_token_rotation.json`（移出协作者时自动换钥并同步目标分支 `.lfsconfig`，宽限期后废止旧密钥）。可选配置 `AUTO_ROTATE_BRANCHES=main,release` 限定轮换分支白名单、`AUTO_ROTATE_PR_MODE=auto|always|never`（默认 `auto`，直推受保护分支被拒时自动开临时分支提 PR 并尝试合并/开启 Auto-merge/自动兼容 Merge Queue，`always` 则始终走 PR；合并方式由 `AUTO_ROTATE_PR_MERGE_METHOD=squash|merge|rebase` 控制），以及 `AUTO_ROTATE_PENDING_MAX_GRACE_SECS`（默认 `3600` 秒，限制 PR 挂起期间旧密钥的最长存活上限，`0` 表示立即作废）。**严禁对公开仓库使用路径密钥模式。**
   - **纯 HTTPS（GitHub PAT / CI `GITHUB_TOKEN`）**：开箱即用，无需额外服务端 GitHub Token。
2. 启动容器（`docker compose up -d --build`）并验证 `http://127.0.0.1:<port>/healthz` 返回 `200 OK`、容器内 `git-lfs-oss verify-oss --write-test` 通过。
3. 配置 Nginx HTTPS 反代（参考 `nginx/git-lfs-oss.conf.example`）与自动续期 TLS 证书：禁止对外暴露 `/healthz`，保留 `Authorization` 头，关闭缓存，并对 `/k/` 路由设置 `access_log off`。

### 步骤 2：迁移前基准测速
- 在独立临时裸仓/干净克隆中实测原 GitHub LFS 拉取耗时与速率（不修改用户日常开发工作区）。

### 步骤 3：全量迁移历史 LFS 对象（先搬完，再切换）
1. 通过 `git clone --mirror`（或干净克隆执行 `git lfs fetch --all`）获取远端所有分支/Tag 的全历史 LFS 对象。
2. 使用内置高并发迁移器并发搬运到 OSS（默认开启 SHA-256 校验与去重，可断点续传）：
   ```bash
   docker run --rm --env-file /path/to/.env \
     -v /path/to/repo/.git/lfs/objects:/objects:ro \
     git-lfs-oss:latest migrate \
     --owner your-org --repo your-repo --objects-dir /objects --concurrency 32
   ```
3. 用 OSS `ListObjectsV2` 对账确认 `missing == 0`。

### 步骤 4：端到端验证与灰度切换
1. 逐项验证：
   - **路径密钥模式（如启用）**：合法路径密钥读写 `200`、错误密钥或跨仓库路径 `403`、Nginx 与容器日志均无明文密钥泄露；若开启自动轮换，确认启动日志出现 `initialized auto-rotation baseline`。
   - **纯 HTTPS 链路（含 CI / 公开库）**：无凭据 `401`（若仓库在 `PUBLIC_READ_REPOS` 中则匿名 `download` 返回 `200`、匿名 `upload` / `/locks/verify` 仍返回 `401`）、错误 Token `401`、非白名单组织 `403`、合法 PAT / `GITHUB_TOKEN` 读写 `200`、上传去重 `HEAD` 跳过。
2. 实测迁移后同条件拉取速度，交付迁移前后对比数据供用户验收；确认后再按所选模式将 `.lfsconfig` 合并至目标仓库主分支及活跃分支：
   - 路径密钥（推荐私有库）：`url = https://lfs.example.com/k/<64位hex>/your-org/your-repo`
   - 纯 HTTPS（公开库 / 按人权限隔离）：`url = https://lfs.example.com/your-org/your-repo`（若启用 `PUBLIC_READ_REPOS`，建议一并配置 `locksverify = false` 以免外部贡献者推送纯代码提交时触发 `/locks/verify` 鉴权弹窗）

---

## 5. 故障排查速查

- **`SignatureDoesNotMatch`**：检查 `OSS_REGION` 不要带 `oss-` 前缀、宿主机时钟同步（NTP），以及 `PUT` 需携带 `Content-Type: application/octet-stream`。
- **容器重启后旧路径密钥复活**：检查 Docker Compose 是否持久化挂载了 `/data` 卷保存 `AUTO_ROTATE_STATE_PATH`（默认 `/data/path_token_rotation.json`）。
- **目标服务器无法访问 Docker Hub**：在构建机 `docker build` 后推送至 GHCR，或通过 `docker save | gzip | ssh <host> docker load` 直接导入镜像。
