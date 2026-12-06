# AGENTS.md

本文件面向在本仓库中协作的 AI Coding Agent 与自动化运维工具，定义开发规范、安全脱敏边界以及接入/部署/迁移的标准作业流程（SOP）。

---

## 1. 仓库定位与架构边界

`git-lfs-oss` 是一个**公开开源（Public）**的通用 Git LFS Batch API 服务端、内建 SSH 认证器与迁移工具，基于 Rust (`tokio` + `axum` + `russh` + `rustls`) 构建，后端对接阿里云 OSS（V4 `OSS4-HMAC-SHA256` 预签名直传）。

核心不变量：
- **数据面零中转**：服务端只处理 JSON 元数据与鉴权，绝不代理二进制大文件流。
- **鉴权三模式与安全边界**：
  - HTTP 模式支持 GitHub PAT（内存中仅以 `SHA-256(token):owner/repo` 作 `moka` 缓存键）及 SSH 签发的短期 HMAC Token（`lfs1.*`，严格绑定单仓库与操作类型）。
  - 内建 SSH 模式（`russh`）仅响应 `git-lfs-authenticate <owner>/<repo> <download|upload>`，拒绝一切 shell/PTY/转发/其他命令；未命中组织成员公钥时，仅返回**不含任何凭据**的纯 HTTPS `href`，交由 HTTPS 层强制鉴权。
  - 可选私有库路径密钥模式（`REPO_PATH_TOKENS`，默认关闭）：提供 `/k/{path_token}/{owner}/{repo}/...` 路由，按 `owner/repo` 严格隔离与常数时间比对；Rust `TraceLayer` 与 Nginx 均对 `/k/` 路径脱敏/免记访问日志，绝不落盘明文密钥，仅限私有仓库使用。
- **无状态与极简容器**：不引入数据库；容器以非 root 用户（UID 10001）、`read_only: true`、`cap_drop: ALL` 运行，仅 `/data` 挂载持久化卷保存 Ed25519 SSH Host Key。
- **单二进制多子命令**：`serve` / `migrate` / `verify-oss` / `healthcheck`。

---

## 2. 严格安全与脱敏铁律（Public 开源必守）

在提交任何代码、测试、文档、配置文件、Issue 模板或 Commit Message 之前，**必须遵守以下红线**：

1. **禁止提交任何真实环境信息**：
   - 不得出现真实域名、服务器公网/内网 IP、SSH 主机别名。
   - 不得出现任何真实私有项目名、内部业务名称、账号 ID、Bucket 名称、RAM 用户名或真实 GitHub 成员名。
   - 不得出现任何 AccessKey ID / AccessKey Secret / GitHub Token / SSH 私钥 / `LFS_TOKEN_SECRET`。
2. **所有示例与文档必须使用标准占位符**：
   - 域名：`lfs.example.com`
   - 组织与仓库：`your-org/your-repo`、`example-org/demo`
   - Bucket：`your-lfs-bucket`、`example-bucket`
   - 凭据：`REPLACE_WITH_YOUR_ACCESS_KEY_ID`、`REPLACE_WITH_YOUR_ACCESS_KEY_SECRET`、`REPLACE_WITH_READONLY_GITHUB_TOKEN`
3. **推送前自检**：确认工作区与提交历史不含 `.env`、云厂商 AccessKey、GitHub Token、OpenSSH 私钥文件及私有环境标识。

---

## 3. 代码结构与修改规范

| 文件 | 职责 |
| :--- | :--- |
| `src/main.rs` | CLI 入口，并发运行 HTTP 与可选 SSH 服务端并共享优雅停机信号 |
| `src/config.rs` | 环境变量加载（HTTP / OSS / Auth / SSH）与启动期严格校验 |
| `src/oss.rs` | 阿里云 OSS V4 (`OSS4-HMAC-SHA256`) 预签名算法与异步 `HEAD/PUT/GET/ListObjectsV2` 客户端 |
| `src/token.rs` | SSH→HTTPS 短期 HMAC-SHA256 内部会话 Token (`lfs1.*`) 签发与常数时间验签 |
| `src/auth.rs` | HTTP Basic/Bearer 提取、内部短期 Token 验签、白名单校验、GitHub API 权限校验、动态路径密钥表与 `moka` 缓存 |
| `src/rotate.rs` | 私有库协作者移出检测、64 位随机路径密钥自动轮换、全分支 `.lfsconfig` 自动同步与 `/data` 原子状态持久化 |
| `src/ssh.rs` | 纯 Rust `russh` `git-lfs-authenticate` 服务端、GitHub 组织 SSH 公钥同步、持久化 Host Key 与无密钥回退 HTTPS 逻辑 |
| `src/lfs.rs` | Axum 路由（`/{owner}/{repo}/objects/batch`、`/verify`、`/healthz`）与 LFS 协议响应 |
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

当用户要求“为某个 GitHub 仓库部署/接入 `git-lfs-oss` 并完成迁移”时，按以下严格顺序执行：

### 步骤 1：部署与健康检查
1. 在目标宿主机创建权限 `0600` 的 `.env`（位于 Git 仓库外），填入真实 `OSS_*`、`ALLOWED_ORGS`、`LFS_PUBLIC_URL`；若启用 SSH 免密复用，追加 `LFS_SSH_BIND=0.0.0.0:2222`、`GITHUB_SSH_RESOLVER_TOKEN` 并挂载 `/data` 持久化 SSH Host Key，确认安全组放行 TCP `2222`。
2. 启动容器并验证 `http://127.0.0.1:<port>/healthz` 返回 `200 OK`、容器内 `git-lfs-oss verify-oss --write-test` 通过。
3. 配置 Nginx HTTPS 反代（参考 `nginx/git-lfs-oss.conf.example`）与自动续期 TLS 证书。

### 步骤 2：迁移前基准测速
- 在独立临时裸仓中实测原 GitHub LFS 拉取耗时与速率（不修改用户日常开发工作区）。

### 步骤 3：全量迁移历史 LFS 对象（先搬完，再切换）
1. 通过 `git clone --mirror` 获取远端所有分支/Tag 全历史 LFS 对象清单（OID + 精确字节数）。
2. 使用 `git-lfs-oss migrate` 并发搬运到 OSS（默认开启 SHA-256 校验），最后用 OSS `ListObjectsV2` 对账确认 `missing == 0`。

### 步骤 4：端到端验证与灰度切换
1. 验证 **HTTPS 链路**：无凭据 `401`、错误 Token `401`、非白名单组织 `403`、合法 PAT 读写 `200`、上传去重 `HEAD` 跳过。
2. 若启用 SSH，验证 **SSH 双链路**：
   - 已登记 GitHub SSH 公钥 → `git-lfs-authenticate` 返回含短期 `Bearer lfs1.*` 的 JSON，`git lfs fetch` 零密码弹窗直连 OSS 满速拉取。
   - 无 SSH 密钥 / 未登记公钥 → 静默进入回退模式返回纯 `{"href":"https://..."}`（无 Token），触发 `git-lfs` 标准 HTTPS `401` 弹窗认证。
   - 非法命令（如 `ls` / shell）→ 严格拒绝。
3. 交付迁移前后对比数据供用户验收；确认后再将 `.lfsconfig` 合并至目标仓库主分支及活跃分支。

---

## 5. 故障排查速查

- **`SignatureDoesNotMatch`**：检查 `OSS_REGION` 不要带 `oss-` 前缀、宿主机时钟同步（NTP），以及 `PUT` 需携带 `Content-Type: application/octet-stream`。
- **SSH 总是走 HTTPS 回退没命中公钥**：确认客户端该 SSH 密钥已加入 `ssh-agent` 或位于默认 `~/.ssh/id_ed25519` / `id_rsa`，且对应公钥已添加到 GitHub 个人设置；同时确认 `GITHUB_SSH_RESOLVER_TOKEN` 具备 `read:org` 权限以拉取组织成员列表。
- **容器重启后客户端提示 `REMOTE HOST IDENTIFICATION HAS CHANGED`**：检查 Docker Compose 是否持久化挂载了 `/data` 卷保存 `LFS_SSH_HOST_KEY_PATH`。
- **目标服务器无法访问 Docker Hub**：在构建机 `docker build` 后推送至 GHCR，或通过 `docker save | gzip | ssh <host> docker load` 直接导入镜像。
