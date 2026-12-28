# DecryptHub CLI (`dh`)

[![CI](https://github.com/decrypthub/dh/actions/workflows/ci.yml/badge.svg)](https://github.com/decrypthub/dh/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/decrypthub/dh)](https://github.com/decrypthub/dh/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

[English](./README.md) · [简体中文](./README.zh.md)

[DecryptHub](https://decrypthub.cn) 官方开源命令行工具——提供跨 Agent 统一登录、文章/动态/资源检索、内容发布、图片上传，以及带静态安全审计的 AI Skill 安装与管理能力。

## 为什么可以放心审计与安装

- **极简依赖面**：除 Go 标准库外仅依赖 **1 个外部包**（`golang.org/x/sys`，仅用于交互式 Harness 选择器的终端原始模式）。
- **零遥测**：只连接你配置的 DecryptHub 站点（默认 `https://decrypthub.cn`），以及浏览器 PKCE 登录时的本机 `127.0.0.1` 回调。
- **可验证构建**：所有带 tag 的 Release 由 GitHub Actions（Action 已固定到完整 commit SHA）以 `CGO_ENABLED=0 -trimpath` 编译，附带 `checksums.txt`、`latest.json` 与 GitHub build provenance attestation。
- **动态仅只读**：`dh post` 仅提供 `list` / `get` / `comments` 三个只读子命令，无任何隐藏命令。

## 安装方式

### 1. 从源码安装（最推荐）

```sh
go install github.com/decrypthub/dh/cmd/dh@latest
```

或克隆到本地自行编译：

```sh
git clone https://github.com/decrypthub/dh.git
cd dh
go build -trimpath -o dh ./cmd/dh
```

### 2. 从 GitHub Releases 下载并校验

前往 [Releases](https://github.com/decrypthub/dh/releases) 下载对应平台压缩包和 `checksums.txt`，校验后使用：

```sh
# 校验 SHA-256
sha256sum -c --ignore-missing checksums.txt

# 可选：校验 GitHub 构建溯源证明（attestation）
gh attestation verify dh_<version>_<os>_<arch>.tar.gz --repo decrypthub/dh
```

### 3. 一键安装脚本

脚本源码已完整公开在 [`install/`](./install/) 目录，可先审阅再执行：

- **macOS / Linux**：
  ```sh
  curl -fsSL https://decrypthub.cn/install.sh | bash
  ```
- **Windows (PowerShell)**：
  ```powershell
  irm https://decrypthub.cn/install.ps1 | iex
  ```

安装脚本会强制校验 64 位 SHA-256 摘要及合法文件名，缺失校验工具或摘要时默认失败退出。

### 安装脚本环境变量

| 变量 | 说明 |
| --- | --- |
| `DECRYPTHUB_HOST` | 覆盖服务地址（默认 `https://decrypthub.cn`；除 loopback 外强制 HTTPS） |
| `DECRYPTHUB_INSTALL_DIR` | 覆盖安装目录（默认 `~/.decrypthub/bin`） |
| `DH_NO_SKILL=1` | 仅安装 `dh` 二进制，跳过官方 `decrypthub-research` Skill 安装 |

## 快速开始

```sh
# 浏览器 PKCE 登录（本机所有 AI Agent 共享凭据）
dh auth login

# 无头环境 / SSH / 容器使用设备码登录
dh auth login --device

# 通过 stdin 导入已有 API Key
echo "$DECRYPTHUB_API_KEY" | dh auth login --with-token

# 多账号管理
dh auth status
dh auth list
dh auth switch <handle>
dh auth logout [handle|--all]

# 检索与阅读
dh search "frida" --limit 5
dh article get <slug-or-id>
dh post list --q "CVE" --limit 10          # 仅只读
dh post get <postID>
dh post comments <postID>

# AI Skill 管理（支持 14 个主流 Agent 目录）
dh skill agents --all
dh skill inspect <slug>[@version]          # 安装前查看文件树与静态安全审计
dh skill install <slug>[@version]
dh skill install --official
dh skill audit                             # 审计本机已安装的全部 Skill
dh skill sync --frozen                     # 按 lockfile 严格校验 SHA-256
dh skill check
dh skill update --all
dh skill doctor

# 发布与管理本人内容（默认草稿 + 私密）
dh article create --title "标题" --file ./article.md --status DRAFT --visibility PRIVATE
dh article update <articleID> --file ./article.md --summary "更新说明"
dh article publish <articleID> --visibility PUBLIC
dh upload ./fig1.png ./fig2.jpg
dh resource publish ./my-skill --title "我的 Skill" --version 1.0.0 --kind SKILL
dh collection list
```

所有命令均支持 `--json` 供脚本或 AI Agent 解析；任意命令可通过 `--account <handle>` 或 `DECRYPTHUB_ACCOUNT` 临时切换账号。

## 常用环境变量

| 变量 | 说明 |
| --- | --- |
| `DECRYPTHUB_HOST` | 默认 DecryptHub 站点地址（`https://decrypthub.cn`） |
| `DECRYPTHUB_CONFIG_DIR` | 覆盖配置/凭据目录（默认 `~/.decrypthub`） |
| `DECRYPTHUB_API_KEY` | 直接通过环境变量提供 API Key（不落盘） |
| `DECRYPTHUB_ACCOUNT` | 临时指定已登录账号 handle |
| `NO_COLOR` | 禁用交互式提示的 ANSI 颜色 |

## 安全与行为边界说明

- **传输安全**：远端请求强制使用 `https://`（仅 `127.0.0.1` / `localhost` / `::1` 允许 `http://`）；拦截 `HTTPS → HTTP` 降级重定向，跨域重定向自动剥离 `Authorization` 与 `X-API-Key`。
- **防恶意 lockfile 窃取密钥**：`dh skill sync` 与 `dh skill check` 会拒绝静默连接 `decrypthub-skills.json` 或 `.decrypthub-skill.json` 中声明的非当前站点 `host`（须显式传 `--host` 覆盖）；`ResolveAuthForHost` 亦支持对不可信元数据来源禁用环境变量密钥。
- **本机凭据权限**：Token（`dhk_*`）通过原子临时文件写入 `~/.decrypthub/credentials.json`，类 Unix 系统下目录 `0700`、文件 `0600`；Windows 下依赖用户目录 ACL 保护。
- **文章本地图片自动上传**：`dh article create/update` 默认会自动上传正文引用的本地图片（魔数校验仅限 JPEG/PNG/WebP/GIF、≤ 5MB）并替换为 CDN URL；涉及敏感草稿时请显式传入 `--no-upload-images`。
- **资源打包过滤**：`dh resource publish` 自动跳过软链，并排除 `.git`、`node_modules`、`.env*`、`credentials.json`、`.npmrc`、`.netrc`、`.git-credentials`、`id_rsa`、`id_ed25519`、`*.pem`、`*.key`、`*.p12`、`*.pfx`。
- **官方 Skill 自审计提示**：`skills/decrypthub-research/SKILL.md` 正文内包含 `curl | bash` 安装示例及 `~/.decrypthub/credentials.json` 说明，手动运行 `dh skill audit` 时静态规则会给出提示，属预期启发式行为。

完整安全策略与漏洞上报方式见 [SECURITY.md](./SECURITY.md)，版本变更见 [CHANGELOG.md](./CHANGELOG.md)。

## 开源协议

[MIT](./LICENSE)
