# git-lfs-oss

一个基于 **Rust** 构建的高性能 **Git LFS Batch API** 服务端与高速迁移工具，将 GitHub 仓库的 Git LFS 大文件托管到你自己的**阿里云 OSS**，同时直接复用 **GitHub 仓库读写权限**做鉴权。

代码继续留在 GitHub，大文件直连你的阿里云 OSS —— 既彻底解决国内拉取 GitHub LFS 缓慢的问题，也能直接停掉昂贵的 GitHub LFS 流量包，只付一份 OSS 存储/流量费用。

---

## 核心架构

```text
                       1. POST /:owner/:repo/objects/batch (仅几十 KB JSON)
  ┌──────────────────┐ ──────────────────────────────────────────────────▶ ┌─────────────────────┐
  │  Git LFS Client  │                                                     │  git-lfs-oss (Rust) │
  │  (开发机 / CI)    │ ◀────────────────────────────────────────────────── │  Nginx + Docker     │
  └──────────────────┘  3. 返回 OSS V4 预签名 URL (有效期默认 15 分钟)      └──────────┬──────────┘
           │                                                                          │
           │ 4. 大文件直连 OSS 满速并发上传 / 下载                                      │ 2. 校验权限 (moka 缓存)
           │    (二进制流量 100% 不经过你的服务器)                                     ▼
           ▼                                                                ┌───────────────────┐
  ┌──────────────────────────┐                                              │    GitHub API     │
  │   Alibaba Cloud OSS      │ ◀── 服务端上传去重 HEAD 优先走阿里云内网 ────│ (pull / push 权限) │
  │   (私有 Bucket, V4 签名)  │                                              └───────────────────┘
  └──────────────────────────┘
```

## 核心特性

- **极致性能与极低资源占用**：Rust + `tokio` + `axum` + `rustls` 单二进制实现，零 GC 抖动，常驻内存约 ~10 MB，单容器即可轻松支撑百人团队并发。
- **二进制流量零中转**：客户端拿到 **OSS V4（`OSS4-HMAC-SHA256`）预签名链接**后直接与阿里云 OSS 并发传输，完全不占用你服务器的公网带宽。
- **团队切换无感、零插件**：只需要在目标仓库提交一个 2 行的 `.lfsconfig`，团队成员（Windows / macOS / Linux / CI）无需安装任何第三方插件，继续使用原生 `git clone / pull / push`。
- **直接复用 GitHub 权限（无需 VPN / 无需自建账号体系）**：
  - 实时校验成员的 GitHub Token（PAT / CI `GITHUB_TOKEN`）对目标仓库的 `pull` / `push` 权限。
  - 只读成员自动禁止上传；成员离职移出 GitHub 组织后，权限随缓存到期自动失效。
  - 内置 `moka` 并发请求合并缓存（内存中仅以 SHA-256 哈希做键，**不保存明文 Token**）。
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
# 编辑 .env，填入 OSS_BUCKET / OSS_REGION / OSS_ACCESS_KEY_ID / OSS_ACCESS_KEY_SECRET / ALLOWED_ORGS
```

启动容器：

```bash
docker compose up -d --build
```

验证服务健康：

```bash
curl -fsS http://127.0.0.1:8080/healthz
# 输出: {"status":"ok"}
```

验证 OSS V4 签名与连通性（可选加 `--write-test` 跑一次极小对象的 `PUT -> HEAD -> GET` 闭环自检）：

```bash
docker compose exec git-lfs-oss git-lfs-oss verify-oss --write-test
```

---

### 第 3 步：配置 Nginx 反代与 HTTPS

参考仓库内置的 [nginx/git-lfs-oss.conf.example](nginx/git-lfs-oss.conf.example)：

- 将你的域名（如 `lfs.example.com`）A 记录指向服务器公网 IP。
- 使用 Certbot / Let's Encrypt 签发证书。
- Nginx 反代至 `http://127.0.0.1:8080`（或同 Docker 网络下的容器名），注意：
  - 保留 `Authorization` 请求头（用于 GitHub Token 鉴权）。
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
export OSS_BUCKET=your-lfs-bucket
export OSS_REGION=cn-shanghai
export OSS_ENDPOINT=https://oss-cn-shanghai.aliyuncs.com
export OSS_ACCESS_KEY_ID=REPLACE_WITH_YOUR_ACCESS_KEY_ID
export OSS_ACCESS_KEY_SECRET=REPLACE_WITH_YOUR_ACCESS_KEY_SECRET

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

只需在你的 GitHub 仓库根目录新增 `.lfsconfig` 并提交：

```ini
[lfs]
    url = https://lfs.example.com/your-org/your-repo
```

提交并合并后：
- 团队成员继续使用原生的 `git clone` / `git pull` / `git push`。
- **首次使用提示**：由于 LFS 域名已切换为你的自建 HTTPS 域名，成员第一次拉取或推送时，Git 会弹出一次登录框，输入自己的 **GitHub 用户名 + GitHub Personal Access Token（需具备仓库读写权限）** 后，系统的 Git Credential Manager 会自动记住，后续全程无感。
- **GitHub Actions CI**：直接在 `actions/checkout` 前配置 HTTP Basic 凭据（可使用仓库 `GITHUB_TOKEN` 或专用 PAT）即可正常拉取。
- **多项目复用**：同一个 `git-lfs-oss` 服务可直接服务 `ALLOWED_ORGS` 下的任意数量仓库，每个新项目只需添加各自对应的 `.lfsconfig`（`url = https://lfs.example.com/<owner>/<new-repo>`）即可，无需重启服务。

---

## 环境变量说明

完整带注释模板见 [.env.example](.env.example)。核心项如下：

| 变量名 | 必填 | 默认值 | 说明 |
| :--- | :---: | :--- | :--- |
| `LFS_BIND` | 否 | `0.0.0.0:8080` | 服务监听地址 |
| `OSS_BUCKET` | **是** | - | 阿里云 OSS 私有 Bucket 名称 |
| `OSS_REGION` | **是** | - | 地域 ID（**不带 `oss-` 前缀**，如 `cn-shanghai`） |
| `OSS_ENDPOINT` | 否 | `https://oss-<region>.aliyuncs.com` | 返回给客户端直连预签名用的公网 Endpoint |
| `OSS_INTERNAL_ENDPOINT` | 否 | 空 | 服务端自身发 `HEAD`/`List` 请求用的阿里云内网 Endpoint（同区免流+低延迟） |
| `OSS_DOWNLOAD_BASE_URL` | 否 | 空 | 可选：下载预签名使用的自定义 CNAME / CDN 域名 |
| `OSS_KEY_PREFIX` | 否 | `lfs` | OSS 对象键前缀 |
| `OSS_ACCESS_KEY_ID` | **是** | - | RAM 子账号 AccessKey ID |
| `OSS_ACCESS_KEY_SECRET` | **是** | - | RAM 子账号 AccessKey Secret |
| `OSS_PRESIGN_EXPIRES_SECS` | 否 | `900` | 预签名 URL 有效时间（秒，最大 `604800`） |
| `ALLOWED_ORGS` | 推荐 | 空 | 允许使用的 GitHub 组织白名单（逗号分隔） |
| `ALLOWED_REPOS` | 否 | 空 | 允许使用的仓库白名单（`owner/repo`，逗号分隔） |
| `AUTH_CACHE_TTL_SECS` | 否 | `600` | GitHub 权限校验结果内存缓存 TTL（秒） |
| `LFS_DOWNLOAD_CHECK_EXISTS` | 否 | `false` | 下载前是否先发 OSS `HEAD` 检查对象存在性（默认 `false` 零额外 RTT 最快） |
| `LFS_ENABLE_VERIFY` | 否 | `false` | 是否开启上传后的 `/verify` 回调校验（需同时设置 `LFS_PUBLIC_URL`） |
| `STATIC_READ_TOKENS` / `STATIC_WRITE_TOKENS` | 否 | 空 | 可选：供特殊 CI 场景使用的静态只读/读写 Token |

---

## 本地开发与测试

```bash
# 代码格式检查
cargo fmt --all -- --check

# 静态检查（零警告要求）
cargo clippy --all-targets -- -D warnings

# 单元测试
cargo test --all-targets

# 本地构建 Release 二进制
cargo build --release
```

## 安全与最佳实践

1. **绝不提交密钥**：`.env` 与 `*.env` 已加入 `.gitignore` 和 `.dockerignore`，所有生产凭据仅保存在目标宿主机的 `chmod 600` 文件中。
2. **最小权限 RAM 策略**：切勿为服务分配主账号 AK 或 `AliyunOSSFullAccess`，严禁授予 `oss:DeleteObject`。
3. **始终配置 `ALLOWED_ORGS`**：公网部署时务必配置组织白名单，避免被外部任意 GitHub 仓库滥用。
4. **注意 GitHub 网页端行为**：大文件迁出到自有 OSS 后，GitHub 网页界面无法直接预览或下载这些二进制文件，仅显示指针文本，本地 Git 客户端和 CI 不受影响。

## License

[MIT](LICENSE)
