# git-lfs-oss

一个基于 **Rust** 构建的高性能 **Git LFS Batch API** 服务端、内建 **SSH 免密认证器** 与高速迁移工具，将 GitHub 仓库的 Git LFS 大文件托管到你自己的**阿里云 OSS**，同时直接复用 **GitHub 仓库读写权限（支持本地 SSH 密钥自动复用 + 无 SSH 时自动回退 HTTPS 登录框）**。

代码继续留在 GitHub，大文件直连你的阿里云 OSS —— 既彻底解决国内拉取 GitHub LFS 缓慢的问题，也能直接停掉昂贵的 GitHub LFS 流量包，只付一份 OSS 存储/流量费用。

---

## 核心架构

```text
  [可选] 0. ssh -p 2222 git@lfs.example.com git-lfs-authenticate /org/repo download
            ├─ 本地 SSH 公钥命中 GitHub 成员公钥 ─▶ 返回 15 分钟短期 Bearer Token + HTTPS 地址 (0 弹窗!)
            └─ 无 SSH 密钥 / 公钥未命中 ──────────▶ 返回纯 HTTPS 地址 ─▶ 401 触发标准 Git HTTPS 登录框

                       1. POST /:owner/:repo/objects/batch (仅几十 KB JSON)
  ┌──────────────────┐ ──────────────────────────────────────────────────▶ ┌─────────────────────┐
  │  Git LFS Client  │                                                     │  git-lfs-oss (Rust) │
  │  (开发机 / CI)    │ ◀────────────────────────────────────────────────── │  HTTP + 内建 SSH    │
  └──────────────────┘  3. 返回 OSS V4 预签名 URL (有效期默认 15 分钟)      └──────────┬──────────┘
           │                                                                          │
           │ 4. 大文件直连 OSS 满速并发上传 / 下载                                      │ 2. 校验权限 (moka 缓存)
           │    (二进制流量 100% 不经过你的服务器)                                     ▼
           ▼                                                                ┌───────────────────┐
  ┌──────────────────────────┐                                              │    GitHub API     │
  │   Alibaba Cloud OSS      │ ◀── 服务端上传去重 HEAD 优先走阿里云内网 ────│ (SSH 公钥 & 权限)  │
  │   (私有 Bucket, V4 签名)  │                                              └───────────────────┘
  └──────────────────────────┘
```

## 核心特性

- **极致性能与极低资源占用**：Rust + `tokio` + `axum` + `russh` + `rustls` 单二进制实现，零 GC 抖动，常驻内存仅数 MB，单容器即可轻松支撑百人团队高并发。
- **二进制流量零中转**：客户端拿到 **OSS V4（`OSS4-HMAC-SHA256`）预签名链接**后直接与阿里云 OSS 并发传输，完全不占用你服务器的公网带宽。
- **SSH 密钥自动复用 + 优雅回退 HTTPS（零客户端插件）**：
  - 内建纯 Rust SSH 认证服务（`git-lfs-authenticate`，默认监听 `2222`，无需配置宿主机 `sshd`）。
  - 成员若本地已有 GitHub SSH 密钥（`ssh-agent` 或 `~/.ssh/id_ed25519` / `id_rsa`），自动完成密码学验签并校验其 GitHub 仓库读/写权限，直接签发短期内部 Token 走 HTTPS + OSS 满速传输，**无需申请 PAT、无登录弹窗**。
  - 若成员本地没有 SSH 密钥或公钥未匹配，服务端静默进入无特权回退模式返回纯 HTTPS 地址，由原生 Git Credential Manager 弹出一次标准登录框填写 GitHub PAT 并自动记住。
  - 自动生成并持久化 Ed25519 Server Host Key（挂载 `/data` 卷，升级重启不触发指纹变更警告）。
- **直接复用 GitHub 权限（无需 VPN / 无需自建账号体系）**：
  - 只读成员自动禁止上传；成员离职移出 GitHub 组织后，SSH 与 HTTPS 权限随缓存到期自动失效。
  - 内存缓存中对 PAT 仅以 SHA-256 哈希做键，**不保存明文 Token**。
  - 支持 `ALLOWED_ORGS` / `ALLOWED_REPOS` 白名单，防止陌生仓库滥用你的服务。
- **多仓库天然复用**：一套部署同时服务整个组织下的多个仓库，按 `<prefix>/<owner>/<repo>/objects/<aa>/<bb>/<oid>` 严格隔离存储路径。
- **内置高速并发迁移器 (`migrate`)**：
  - 预先调用 `ListObjectsV2` 一次性拉取 OSS 已有对象列表，天然支持**去重与断点续传**。
  - 支持流式上传大文件（恒定低内存占用）+ 上传前本地 **SHA-256 完整性校验** + 自动重试。

---

## 快速开始

### 第 1 步：准备阿里云 OSS 与最小权限 RAM 密钥

1. **创建私有 OSS Bucket**：
   - 地域建议与部署服务器保持同一地域（例如 `cn-shanghai`，服务端 `HEAD` 去重可直接走阿里云内网，免费且延迟 ~2ms）。
   - 存储类型：**标准存储**；冗余类型：**本地冗余存储（LRS）**；读写权限：**私有**（保持「阻止公共访问」开启）。
   - 关闭版本控制（LFS 对象按 SHA-256 内容寻址且不可变，无需对象版本控制）。

2. **创建最小权限 RAM 策略**（不授予 `DeleteObject`，彻底防止误删或密钥泄漏导致删库）：

```json
{
  "Version": "1",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "oss:GetObject",
        "oss:PutObject",
        "oss:ListObjects"
      ],
      "Resource": [
        "acs:oss:*:*:your-lfs-bucket",
        "acs:oss:*:*:your-lfs-bucket/*"
      ]
    }
  ]
}
```

> 阿里云 OSS 的 `HeadObject` 权限已包含在 `oss:GetObject` 中。

3. **创建 RAM 子账号**：仅开启「使用永久 AccessKey 访问」（禁止控制台登录），绑定上述自定义策略，并妥善保存 `AccessKey ID` 和 `AccessKey Secret`。

---

### 第 2 步：Docker 部署服务

```bash
git clone https://github.com/fpgames/git-lfs-oss.git
cd git-lfs-oss

cp .env.example .env
chmod 600 .env
# 编辑 .env，填入 OSS_*、ALLOWED_ORGS、LFS_PUBLIC_URL
# 若开启 SSH 自动复用，同时取消注释 LFS_SSH_BIND=0.0.0.0:2222 并填入只读 GITHUB_SSH_RESOLVER_TOKEN
```

启动容器：

```bash
docker compose up -d --build
```

验证服务健康与 OSS V4 连通性：

```bash
curl -fsS http://127.0.0.1:8080/healthz
# 输出: {"status":"ok"}

docker compose exec git-lfs-oss git-lfs-oss verify-oss --write-test
```

若启用了 SSH 认证，检查防火墙/云安全组放行 TCP `2222`，并测试 SSH 握手：

```bash
ssh -p 2222 git@lfs.example.com "git-lfs-authenticate /your-org/your-repo download"
# 命中 GitHub SSH 公钥时，返回包含短期 Authorization: Bearer lfs1.... 的 JSON
# 无匹配 SSH 公钥时，返回纯 {"href":"https://lfs.example.com/your-org/your-repo"} 触发 HTTPS 登录
```

---

### 第 3 步：配置 Nginx 反代与 HTTPS

参考仓库内置的 [nginx/git-lfs-oss.conf.example](nginx/git-lfs-oss.conf.example)：

- 将你的域名（如 `lfs.example.com`）A 记录指向服务器公网 IP。
- 使用 Certbot / Let's Encrypt 签发证书。
- Nginx 反代 HTTP `8080` 端口即可（SSH `2222` 端口直接由容器映射提供），注意：
  - 保留 `Authorization` 请求头（用于 GitHub PAT 与 SSH 短期 Token 鉴权）。
  - 关闭响应缓存（`add_header Cache-Control "no-store" always;`）。
  - 不要对外暴露 `/healthz`。

---

### 第 4 步：迁移已有仓库的历史 LFS 对象（推荐先迁后切）

在正式把 `.lfsconfig` 提交到团队仓库之前，请先把历史所有分支的 LFS 对象搬到 OSS，确保任何人切换历史提交都不会缺文件：

```bash
# 1. 在干净的克隆目录中拉全所有历史 LFS 对象
git clone git@github.com:your-org/your-repo.git repo-migrate
cd repo-migrate
git lfs fetch --all

# 2. 使用内置的高并发迁移器推送到阿里云 OSS（支持断点续传与 SHA-256 校验）
git-lfs-oss migrate \
  --owner your-org \
  --repo your-repo \
  --objects-dir .git/lfs/objects \
  --concurrency 32
```

也可直接通过 Docker 运行迁移（无需本机安装 Rust）：

```bash
docker run --rm --env-file .env \
  -v /path/to/repo/.git/lfs/objects:/objects:ro \
  git-lfs-oss:latest migrate \
  --owner your-org \
  --repo your-repo \
  --objects-dir /objects \
  --concurrency 32
```

---

### 第 5 步：目标项目接入（其他项目一键复用）

在你的 GitHub 仓库根目录新增 `.lfsconfig` 并提交：

#### 模式 A（推荐，开启内建 SSH 时）：SSH 自动复用 + 无 SSH 自动回退 HTTPS
```ini
[lfs]
    url = ssh://git@lfs.example.com:2222/your-org/your-repo
```
- `git-lfs` 自动通过 `git-lfs-authenticate` 换取 HTTPS 地址与短期会话 Token，随后大文件直接走阿里云 OSS 满速并发传输。
- **有默认 SSH 密钥或 `ssh-agent` 的成员**：首次确认主机指纹后全程免密、无密码弹窗。
- **没有 SSH 密钥的成员**：自动平滑回退到 HTTPS 弹窗，填一次 GitHub 用户名 + PAT 永久记住。
- *(可选个人提速：若想跳过 `git-lfs` 探测 `git-lfs-transfer`，可在本地执行 `git config --global lfs.sshtransfer never`，注意不要写入仓库 `.lfsconfig`，否则 `git-lfs` 会忽略并打印安全警告。)*

#### 模式 B（纯 HTTPS，无需开 2222 端口）：
```ini
[lfs]
    url = https://lfs.example.com/your-org/your-repo
```
- 所有成员首次拉取/推送时填一次 GitHub 用户名 + GitHub PAT，由系统 Git Credential Manager 自动记住。

#### 模式 C（私有仓库终极零配置：仓库级路径密钥，仅走 443 端口）：
适合**私有仓库（Private Repo）**且希望全体成员（无论 SSH / HTTPS / GUI / 外网 / CI）只需 `git pull`、**零弹窗、零 SSH 配置、不开 2222 端口**的场景：

1. 生成 64 位随机密钥并配置到服务端 `.env`：
   ```env
   REPO_PATH_TOKENS=your-org/your-private-repo:<64位随机hex密钥>
   ```
   *(支持 `owner/repo:ro:<secret>` 只读模式，以及同仓库配多个逗号分隔密钥做平滑轮换；并在 Nginx 对 `/k/` 关闭 `access_log`。)*
2. 在**私有仓库**根目录写入 `.lfsconfig`：
   ```ini
   [lfs]
       url = https://lfs.example.com/k/<64位随机hex密钥>/your-org/your-private-repo
   ```
- 仅拥有该私有仓库 GitHub 权限的成员能拉取到 `.lfsconfig`；服务端按 `owner/repo` 严格隔离并使用常数时间校验，同时自动脱敏服务端日志中的 `/k/[REDACTED]/...`。
- **安全须知**：切勿将包含路径密钥的仓库转为公开（Public）；建议同时开启下方**离职自动轮换**，无需任何人工操作即可实现踢人后自动换钥与全分支同步。
- **可选全自动离职轮换（无人值守）**：在 `.env` 追加：
  ```env
  AUTO_ROTATE_REPOS=your-org/your-private-repo
  AUTO_ROTATE_GITHUB_TOKEN=REPLACE_WITH_REPO_WRITE_GITHUB_TOKEN
  AUTO_ROTATE_INTERVAL_SECS=300
  AUTO_ROTATE_GRACE_SECS=120
  ```
  开启后，服务端每 5 分钟检查一次仓库协作者列表（基线持久化在 `/data/path_token_rotation.json`）：
  - **新增成员**：仅静默更新基线，不换钥、不发 Commit；
  - **移出成员**：自动生成全新 64 位随机密钥 → 自动提交更新仓库全部分支的 `.lfsconfig` → 持久化新密钥并在 120 秒宽限期后彻底作废旧密钥（返回 `403`）。管理员只需在 GitHub 踢人，全程零手工运维。

> **多项目复用**：同一个 `git-lfs-oss` 服务可直接服务 `ALLOWED_ORGS` 下的任意数量仓库，新项目只需添加各自对应的 `.lfsconfig`，无需重启服务。

---

## 环境变量说明

完整带注释模板见 [.env.example](.env.example)。核心项如下：

| 变量名 | 必填 | 默认值 | 说明 |
| :--- | :---: | :--- | :--- |
| `LFS_BIND` | 否 | `0.0.0.0:8080` | HTTP 服务监听地址 |
| `LFS_PUBLIC_URL` | 开启 SSH 时必填 | 空 | 公网 HTTPS 根地址（如 `https://lfs.example.com`） |
| `LFS_SSH_BIND` | 否 | 空（关闭） | 内建 SSH 认证监听地址（如 `0.0.0.0:2222`） |
| `LFS_SSH_HOST_KEY_PATH` | 否 | `/data/ssh_host_ed25519_key` | 持久化 Ed25519 Host Key 路径 |
| `GITHUB_SSH_RESOLVER_TOKEN` | 开启 SSH 时必填 | 空 | 只读 GitHub Token（需 `read:org` + `repo` 读权限） |
| `LFS_SSH_FALLBACK_HTTPS` | 否 | `true` | 无匹配 SSH 公钥时是否自动回退到 HTTPS 登录 |
| `LFS_SSH_TOKEN_TTL_SECS` | 否 | `900` | SSH 认证签发的短期内部 Token 有效期（秒） |
| `LFS_SSH_KEY_SYNC_INTERVAL_SECS` | 否 | `600` | 后台同步组织成员 SSH 公钥的间隔（秒） |
| `LFS_TOKEN_SECRET` | 否 | 启动随机生成 | 短期内部 Token 的 HMAC-SHA256 签名密钥 |
| `OSS_BUCKET` | **是** | - | 阿里云 OSS 私有 Bucket 名称 |
| `OSS_REGION` | **是** | - | 地域 ID（**不带 `oss-` 前缀**，如 `cn-shanghai`） |
| `OSS_ENDPOINT` | 否 | `https://oss-<region>.aliyuncs.com` | 返回给客户端预签名直连的公网 Endpoint |
| `OSS_INTERNAL_ENDPOINT` | 否 | 空 | 服务端发 `HEAD`/`List` 用的阿里云内网 Endpoint |
| `OSS_DOWNLOAD_BASE_URL` | 否 | 空 | 可选：下载预签名使用的自定义 CNAME / CDN 域名 |
| `OSS_KEY_PREFIX` | 否 | `lfs` | OSS 对象键前缀 |
| `OSS_ACCESS_KEY_ID` / `SECRET` | **是** | - | 最小权限 RAM 子账号 AccessKey |
| `ALLOWED_ORGS` / `ALLOWED_REPOS` | 推荐 | 空 | 允许使用的 GitHub 组织 / 仓库白名单（逗号分隔） |
| `REPO_PATH_TOKENS` | 否 | 空（关闭） | 可选：私有库零配置路径密钥（`owner/repo[:rw\|ro]:<secret>`，逗号分隔） |
| `AUTO_ROTATE_REPOS` | 否 | 空（关闭） | 可选：监控协作者移出并自动轮换路径密钥与全分支 `.lfsconfig` 的私有仓库列表 |
| `AUTO_ROTATE_GITHUB_TOKEN` | 开启自动轮换时 | 回退 `GITHUB_SSH_RESOLVER_TOKEN` | 用于读取协作者名单并更新 `.lfsconfig` 的 GitHub Token |
| `AUTO_ROTATE_INTERVAL_SECS` | 否 | `300` | 检查协作者变更的轮询间隔（秒，60~86400） |
| `AUTO_ROTATE_GRACE_SECS` | 否 | `120` | 全分支 `.lfsconfig` 同步完成后旧密钥的宽限时长（秒，之后返回 `403`） |
| `AUTH_CACHE_TTL_SECS` | 否 | `600` | GitHub 权限校验缓存 TTL（秒） |
| `LFS_DOWNLOAD_CHECK_EXISTS` | 否 | `false` | 下载前是否先发 OSS `HEAD` 检查（默认 `false` 最快） |

---

## 本地开发与测试

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release
```

## 安全与最佳实践

1. **绝不提交密钥**：`.env`、`*.env`、`*.pem`、`*.key` 已加入 `.gitignore` 与 `.dockerignore`，所有生产凭据与 Host Key 仅保存在宿主机 `0600` 文件或持久化 Docker 卷中。
2. **最小权限 RAM 策略**：严禁授予 `oss:DeleteObject` 或主账号 AK。
3. **只读 SSH Resolver Token**：`GITHUB_SSH_RESOLVER_TOKEN` 仅用于只读查询组织成员公钥和仓库协作者权限，不授予写权限。
4. **SSH 回退安全边界**：当 `LFS_SSH_FALLBACK_HTTPS=true` 且客户端无匹配 SSH 密钥时，SSH 会话仅被允许执行单条 `git-lfs-authenticate` 并返回**不含任何 Token**的公开 HTTPS URL，严禁开 Shell、PTY、端口转发或其他任何命令，最终访问权限仍由 HTTPS 端严格校验 GitHub PAT。
5. **始终配置 `ALLOWED_ORGS`**：公网部署时务必配置组织白名单，防止服务被外部仓库滥用。

## License

[MIT](LICENSE)
