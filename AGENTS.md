# AGENTS.md

本文件面向在本仓库中协作的 AI Coding Agent 与自动化运维工具，定义开发规范、安全脱敏边界以及接入/部署/迁移的标准作业流程（SOP）。

---

## 1. 仓库定位与架构边界

`git-lfs-oss` 是一个**公开开源（Public）**的通用 Git LFS Batch API 服务端与迁移工具，基于 Rust (`tokio` + `axum` + `rustls`) 构建，后端对接阿里云 OSS（V4 `OSS4-HMAC-SHA256` 预签名直传）。

核心不变量：
- **数据面零中转**：服务端只处理 JSON 元数据与鉴权，绝不代理二进制大文件流。
- **鉴权无持久化**：内存中仅使用 `SHA-256(token):owner/repo` 作为 `moka` 缓存键，不持久化、不打印任何明文 Token 或 AccessKey。
- **无状态与极简容器**：不引入数据库，容器以非 root 用户、只读根文件系统（`read_only: true`）、`cap_drop: ALL` 运行。
- **单二进制多子命令**：
  - `git-lfs-oss serve`：启动 HTTP 服务。
  - `git-lfs-oss migrate`：高并发流式搬运 `.git/lfs/objects` 到 OSS（自动 `ListObjectsV2` 去重 + SHA-256 校验 + 断点续传）。
  - `git-lfs-oss verify-oss`：验证 OSS V4 签名与桶读写连通性。
  - `git-lfs-oss healthcheck`：容器内建健康探针（不依赖 `curl`）。

---

## 2. 严格安全与脱敏铁律（Public 开源必守）

在提交任何代码、测试、文档、配置文件、Issue 模板或 Commit Message 之前，**必须遵守以下红线**：

1. **禁止提交任何真实环境信息**：
   - 不得出现真实域名、服务器公网/内网 IP、SSH 主机别名。
   - 不得出现任何真实私有项目名、内部业务名称、账号 ID、Bucket 名称或 RAM 用户名。
   - 不得出现任何 AccessKey ID / AccessKey Secret / GitHub Token / htpasswd 摘要。
2. **所有示例与文档必须使用标准占位符**：
   - 域名：`lfs.example.com`
   - 组织与仓库：`your-org/your-repo`、`example-org/demo`
   - Bucket：`your-lfs-bucket`、`example-bucket`
   - 凭据：`REPLACE_WITH_YOUR_ACCESS_KEY_ID`、`REPLACE_WITH_YOUR_ACCESS_KEY_SECRET`
3. **推送前自检命令**：
   在每次向公共远端推送前，执行扫描确认工作区与提交历史无 `.env`、密钥前缀（如 `LTAI`、`ghp_`、`gho_`、`github_pat_`）及私有环境标识。

---

## 3. 代码结构与修改规范

| 文件 | 职责 |
| :--- | :--- |
| `src/main.rs` | CLI 参数解析、日志初始化、优雅停机与各子命令入口 |
| `src/config.rs` | 环境变量加载、默认值与启动期严格校验 |
| `src/oss.rs` | 阿里云 OSS V4 (`OSS4-HMAC-SHA256`) 预签名算法与异步 `HEAD/PUT/GET/ListObjectsV2` 客户端 |
| `src/auth.rs` | HTTP Basic/Bearer 提取、组织/仓库白名单、GitHub API 权限校验、`moka` TTL 缓存、可选静态 Token 常数时间比对 |
| `src/lfs.rs` | Axum 路由（`/{owner}/{repo}/objects/batch`、`/verify`、`/healthz`）与 LFS 协议响应组装 |
| `src/migrate.rs` | 本地对象目录扫描、SHA-256 校验、OSS 列举去重与流式高并发上传 |
| `src/error.rs` | 统一错误类型与 `application/vnd.git-lfs+json` 错误响应（401 自动携带 `WWW-Authenticate`） |

改动代码后的强制验证清单：
```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

修改 `src/oss.rs` 签名逻辑时，除单元测试外，必须在隔离的测试 Bucket 上运行 `git-lfs-oss verify-oss --write-test` 确认真实云端 V4 验签通过。

---

## 4. Agent 自动化部署与新项目接入 SOP

当用户要求“为某个 GitHub 仓库部署/接入 `git-lfs-oss` 并完成迁移”时，按以下严格顺序执行，**不可颠倒步骤 3 与步骤 4**：

### 步骤 1：部署与健康检查
1. 在目标宿主机创建权限为 `0600` 的独立 `.env` 文件（位于 Git 仓库外或被 `.gitignore` 忽略），填入真实的 `OSS_*` 与 `ALLOWED_ORGS`。
2. 构建或拉取镜像并通过 `docker compose up -d` 启动服务。
3. 验证 `http://127.0.0.1:<port>/healthz` 返回 `200 OK`。
4. 在容器内运行 `git-lfs-oss verify-oss --write-test` 确认阿里云 OSS 读写与 V4 签名全部正常。
5. 配置 Nginx HTTPS 反代（参考 `nginx/git-lfs-oss.conf.example`）与 TLS 证书，验证公网 `https://<domain>/<org>/<repo>/objects/batch` 无凭据访问返回 `401` 且包含 `WWW-Authenticate: Basic` 响应头，非白名单组织返回 `403`。

### 步骤 2：迁移前基准测速（建立前后对比基线）
- 在独立临时目录中对原 GitHub LFS 拉取耗时与吞吐速率做实测记录（不要修改用户当前的日常开发工作区）。

### 步骤 3：全量迁移历史 LFS 对象（先搬完，再切换）
1. 在干净临时目录或只读复用本地 `.git/lfs/objects` 缓存后，执行 `git lfs fetch --all` 补齐所有分支的历史 LFS 对象。
2. 使用 `git-lfs-oss migrate --owner <org> --repo <repo> --objects-dir <dir> --concurrency 32` 搬运到 OSS（默认开启 SHA-256 校验，自动跳过 OSS 已存在的完整对象）。
3. 核对迁移汇总：`failed == 0` 且 OSS 中对象数覆盖目标仓库全历史对象数。

### 步骤 4：测试分支验证与端到端闭环测试
1. **不要未经验证直接改动主分支**。先在独立测试分支（或临时克隆中设置 `git config lfs.url https://<domain>/<org>/<repo>`）完成全套实测：
   - **鉴权测试**：无凭据 `401`、错误 Token `401`、非白名单组织 `403`、合法 Token 读写 `200`。
   - **下载测试**：全新清空 LFS 缓存后，从自建 OSS 拉取完整仓库，记录总耗时、文件数、平均速度与 `git lfs fsck` 完整性校验。
   - **上传测试**：使用标准 `git lfs push` 推送一个小测试对象并重新拉回，验证 V4 `PUT` 预签名直传与去重跳过逻辑。
2. 汇总**迁移前 vs 迁移后实测对比数据**交付用户验收。
3. 经用户确认后，再将 `.lfsconfig` 合并至目标仓库主分支及各活跃分支；运行稳定后即可退订 GitHub LFS 流量包。

---

## 5. 故障排查速查

- **`SignatureDoesNotMatch`**：检查 `OSS_REGION` 是否误填了 `oss-` 前缀（正确如 `cn-shanghai`）、服务器系统时钟是否同步（NTP 偏差超过 15 分钟会导致 V4 签名被拒）、以及自定义域名是否已绑定到目标 Bucket。
- **`403 Forbidden`（来自 LFS 服务）**：检查 `ALLOWED_ORGS` / `ALLOWED_REPOS` 白名单，或确认用户的 GitHub Token 对该仓库具备对应权限（`download` 需 `pull`，`upload` 需 `push`）。
- **`401 Unauthorized` 循环弹窗**：检查 Nginx 是否透传了 `Authorization` 头，或用户填写的 GitHub PAT 是否过期/缺少私有仓库 `repo`（或 Fine-grained `Contents: Read/Write`）权限。
- **目标服务器无法访问 Docker Hub**：在可联网构建机 `docker build` 后推送至私有/公开 GHCR，或通过 `docker save | gzip | ssh <host> docker load` 直接导入镜像。
