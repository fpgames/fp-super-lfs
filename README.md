# fp-super-lfs

**代码留在 GitHub，Git LFS 大文件直连你自己的阿里云 OSS —— 国内拉取快 12.2×，彻底砍掉 GitHub LFS 流量包，私有库成员零配置 `git pull`。**

<p align="center">
  <img src="docs/assets/benchmark.png" alt="传统 GitHub LFS vs fp-super-lfs 实测对比：190.1s 降至 15.5s，综合提速 12.2 倍" width="100%" />
</p>

## 解决什么问题 & 如何工作

<p align="center">
  <img src="docs/assets/architecture.png" alt="fp-super-lfs 核心架构与两种鉴权模式" width="100%" />
</p>

- **阿里云 ECS 实例 RAM 角色（零静态 AK/SK）**：部署在阿里云 ECS 时，默认（`OSS_AUTH_MODE=auto`）通过 IMDSv2 自动获取并刷新 STS 临时凭据，在 OSS V4 预签名中携带 `x-oss-security-token`，宿主机 `.env` 无需存放长期 AK/SK；非 ECS 环境继续支持最小权限 RAM AK/SK。
- **私有库路径密钥 + 离职自动轮换**：团队成员无需额外配置直接 `git pull / push`（仅走 443 端口），协作者移出后自动生成新密钥并同步全分支 `.lfsconfig`。
- **公开库匿名只读下载 + Fork PR 安全暂存转正（`PUBLIC_READ_REPOS` / `PUBLIC_FORK_STAGING_REPOS`）**：公开仓库可显式放行匿名 `download`（外部用户零配置 `git clone`）；开启 `PUBLIC_FORK_STAGING_REPOS` 后，无写权限的外部 Fork 贡献者可将 PR 中的 LFS 资源上传到按人隔离的 `_staging/` 暂存区（配额限流、不污染正式库、匿名下载不可见），维护者可本地预览并在 Approve / 合并 PR 时由 `/staging/promote` 流式校验 SHA-256 后自动转正入库。

## 需要准备什么环境

<p align="center">
  <img src="docs/assets/prerequisites.png" alt="部署前只需准备的 4 项环境与 Agent 接入流程" width="100%" />
</p>

---

## Agent 操作指引

本仓库面向 AI Coding Agent 自动化落地设计：完整部署、搬迁、验证与脱敏 SOP 均以纯文本写在 **[AGENTS.md](AGENTS.md)**，全量环境变量模板见 **[.env.example](.env.example)**。

### 给用户：复制下面提示词直接发给你的 Agent

替换占位信息后发给 Cindy / Claude Code / Codex 等具备 SSH 与 Git 能力的 Agent 即可：

```text
请阅读 https://github.com/fpgames/fp-super-lfs 的 AGENTS.md 和 .env.example，帮我部署服务并将目标仓库的历史 LFS 迁移到阿里云 OSS：
- 目标仓库：<owner/repo>（私有库启用路径密钥 + 离职自动轮换；公开库可配置 PUBLIC_READ_REPOS 匿名下载；CI 如需直连可同时保留纯 HTTPS 鉴权）
- 部署服务器：<SSH 主机别名或 IP>
- LFS 域名：https://<lfs.example.com>
- 阿里云 OSS：Bucket=<your-lfs-bucket>，Region=<cn-shanghai>（阿里云 ECS 推荐直接绑定最小权限实例 RAM 角色走 STS 零静态 AK/SK；非 ECS 环境的 RAM AK/SK 与 GitHub Token 仅写入宿主机 0600 权限的 .env，严禁提交进任何仓库）
要求：先完成服务健康检查、全量迁移历史 LFS 对象并核对 missing == 0，输出迁移前后拉取测速对比；经我确认后再提交目标仓库的 .lfsconfig。
```

### 给 Agent：标准执行顺序

1. **先读规范**：阅读 [AGENTS.md](AGENTS.md) 与 [.env.example](.env.example)，严守公开仓库脱敏红线（禁止任何真实密钥、域名、IP、Bucket 进仓库或日志）。
2. **部署与自检**：在宿主机仓库外创建 `0600` `.env`（阿里云 ECS 推荐绑定实例 RAM 角色免填 AK/SK，Docker bridge 强制 IMDSv2 时确认 `HttpPutResponseHopLimit >= 2`）→ `docker compose up -d --build` → 校验 `/healthz` 与 `git-lfs-oss verify-oss --write-test` → 按 [nginx/git-lfs-oss.conf.example](nginx/git-lfs-oss.conf.example) 配置 443 HTTPS（务必对 `/k/` 关闭 `access_log`）。
3. **测速与全量搬迁**：在临时目录测原 GitHub LFS 拉取基准 → `git clone --mirror` 拉全历史对象 → `git-lfs-oss migrate` 并发搬迁到 OSS 并对账确认 `missing == 0`。
4. **端到端验证**：验证路径密钥读写与 `403` 拦截、纯 HTTPS（PAT / CI `GITHUB_TOKEN` / 公开库 `PUBLIC_READ_REPOS` 匿名读与写入 `401`）拦截，输出迁移前后测速对比。
5. **灰度切换**：用户确认后，再将 `.lfsconfig` 合并至目标仓库。

---

## 参考与开发

- **配置模板 / 反代模板 / 完整 Agent SOP**：[.env.example](.env.example) · [nginx/git-lfs-oss.conf.example](nginx/git-lfs-oss.conf.example) · [AGENTS.md](AGENTS.md)
- **本地验证**：`cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings && cargo test --all-targets`
- **License**：[MIT](LICENSE)
