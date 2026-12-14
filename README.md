# WeChat Vault v2 · 微信数据方舟

> **开源、轻量化、开箱即用、可 Docker 部署的微信聊天记录长期归档与阅读系统（v2.0 全新重构版）**

WeChat Vault v2 将零散加密的微信本地数据库、`.dat` V2 / WxAM (`wxgf`) 原图、语音（SILK）、视频、附件、表情包与联系人头像，统一归档到单一 **SQLite WAL + FTS5** 主库与媒体目录中；提供**文库风高颜值 Web 阅览室**、**自动扫码抓密钥侧车**、**Windows 一键推送伴侣 (`keymate`)**、**离线 ZIP 导出**与**每日在线一致性冷备**。

---

## 目录

- [v1 → v2 核心重构亮点](#v1--v2-核心重构亮点)
- [系统架构总览](#系统架构总览)
- [5 分钟快速部署（Docker Compose）](#5-分钟快速部署docker-compose)
- [三种数据接入方式](#三种数据接入方式)
- [从 v1 无损迁移与历史数据维护](#从-v1-无损迁移与历史数据维护)
- [离线导出与一致性冷备](#离线导出与一致性冷备)
- [环境变量速查表](#环境变量速查表)
- [安全设计说明](#安全设计说明)
- [本地开发与全量测试](#本地开发与全量测试)
- [免责声明与开源协议](#免责声明与开源协议)

---

## v1 → v2 核心重构亮点

| 维度 | v1 旧版 | v2 重构版 |
| --- | --- | --- |
| **运行形态与内存** | 多脚本 + 双虚拟环境 + 宿主机冻结卷 | 单一 `wv serve` 常驻进程，空闲约 **50–125 MB RAM** |
| **微信登录与抓密钥** | 手工抓包 / 复杂宿主机配置，升级易掉登录态 | **核心 + 桌面侧车双容器解耦**，升级 `vault` 不断微信登录态；内置 `key-daemon` 自动内存扫描 + Decrypt Judge 实时验真 |
| **Windows 直连伴侣** | 依赖 SMB 共享目录 | `tools/keymate-windows.ps1` / `wv keymate auto` 本地扫进程内存并直推 NAS |
| **全文检索** | 单纯 `LIKE` 全表扫描 | SQLite 外部内容 **FTS5 `trigram` 中文全文检索**（短词 `<3` 字符及非文本类型自动回退 `LIKE`） |
| **微信特色消息与媒体** | 缺头像、引用/表情包/原图不完整 | `.dat` V2 校准解码、**WxAM(`wxgf`) HEVC 原图还原**、视频 (`local_type=43`)、多片 SILK 语音、SHA-256 防重名文件、SSRF 安全表情下载与头像双键索引 |
| **前端体验** | 单页简陋列表 | **文库风极简阅读界面**：亮/暗外观 + **6 套莫奈色卡**、媒体与文件库视图、按日历/全局位置精确定位、移动端底部导航 & PWA |
| **防错与冷备** | 易损坏 WAL / 导入覆盖 | SQLite Online Backup API 每日一致性冷备 + 原始加密库幂等归档快照 |

---

## 系统架构总览

```text
                ┌──────────────────────── Windows 本机 (可选) ─────────────────────────┐
                │  .\tools\keymate-windows.ps1 -NasHost 192.0.2.10 -IncludeMedia      │
                │    └─ 扫描微信进程内存 -> Decrypt Judge 验真 -> HTTP 直推加密库与密钥 │
                └──────────────────────────────────┬──────────────────────────────────┘
                                                   │ HTTPS/HTTP 局域网推送
                                                   ▼
┌───────────────────────────────────── Docker Host / NAS ─────────────────────────────────────┐
│                                                                                             │
│  ┌────────────────────────────────────┐        ┌─────────────────────────────────────────┐  │
│  │ vault (wechat-vault:v2)     :8790  │        │ wechat (wechat-vault-desktop:v2) :13000 │  │
│  │ • FastAPI + Uvicorn + Async Engine │        │ • --profile wechat 可选启动             │  │
│  │ • SQLCipher 4 流式验真解密         │  共享  │ • KasmVNC 官方 Linux 微信桌面           │  │
│  │ • .dat V2 / WxAM 原图 / SILK 解码  │◄──卷──►│ • s6 key-daemon 自动抓密钥并 0600 落盘  │  │
│  │ • Wenku Web UI / SSE / 导出 / 冷备 │        │ • 升级 vault 容器不断微信登录态         │  │
│  └─────────────────┬──────────────────┘        └─────────────────────────────────────────┘  │
│                    ▼                                                                        │
│       WV_DATA_DIR (/data)                         WV_COLD_DIR (/data-cold, 可选)            │
│       ├─ vault_v2.db (WAL + FTS5)                 └─ 每日 SQLite Online Backup + 资产镜像   │
│       ├─ media/ (原图/视频/语音/文件/表情/头像)                                             │
│       ├─ wx_backup/ (passphrase.json / all_keys.json, 0600)                                 │
│       └─ inbox/ · plain_dbs/ · raw-snapshots/                                               │
└─────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 5 分钟快速部署（Docker Compose）

### 1. 准备配置

```bash
cd deploy
cp ../env.example .env
```

编辑 `deploy/.env`，按需修改核心配置：

```dotenv
# 宿主机数据根目录（保存主库、媒体、密钥与快照）
WV_DATA_DIR=/vol1/1000/wechat-vault
# NAS 局域网私有 IP，仅绑定内网端口，切勿直接暴露公网！
WV_BIND_IP=192.0.2.10
# 可选：启用 KasmVNC 微信桌面侧车的访问密码；留空则局域网内免密码进入桌面
WV_PASSWORD=
```

### 2. 启动核心服务（轻量模式）

```bash
docker compose up -d
```

浏览器打开 `http://192.0.2.10:8790`，首次访问会进入安全初始化向导，设置 Web 阅览室访问密码（或选择跳过）。

### 3. 启动内置微信桌面侧车（推荐新手 / 扫码全自动同步）

```bash
docker compose --profile wechat up -d
```

启动后访问 `http://192.0.2.10:13000`（或在方舟顶部点击桌面图标），手机微信扫码登录并打开需要同步的会话 / 在手机端「迁移聊天记录到电脑」：
- 容器内 `key-daemon` 会自动从微信进程扫描并逐库验真密钥，写入 `/data/wx_backup/`；
- 核心容器感知 `db_storage` 与密钥变更后，自动执行增量解密、入库与媒体解析，并在界面实时推送 SSE 进度。

---

## 三种数据接入方式

### 方式 A：NAS 内置微信侧车（全自动免折腾）
见上文 `docker compose --profile wechat up -d`。适合长期挂载同步或一次性手机迁移入库，升级核心镜像时不丢失微信登录态。

### 方式 B：Windows 本机已登录微信一键直推（免开侧车、免配 SMB）
如果您的聊天记录已经在 Windows 电脑版微信（Weixin 4.x `xwechat_files`）中完整保存，可在仓库根目录直接执行：

```powershell
# 一键扫描当前正在运行的 Weixin.exe / WeChat.exe 进程内存并直推 NAS
.\tools\keymate-windows.ps1 -NasHost 192.0.2.10 -IncludeMedia

# 如已设置 Web 密码，通过 -Password 传入（脚本内部通过 WV_PASSWORD 环境变量传递，避免命令行泄露）：
.\tools\keymate-windows.ps1 -NasHost 192.0.2.10 -Password "你的方舟密码" -IncludeMedia
```

或直接使用 Python CLI：

```powershell
# 自动提取、验真并直推数据与密钥
wv keymate auto --nas 192.0.2.10 --include-media

# 若已持有 64 位 hex passphrase 或 all_keys.json：本地 Decrypt Judge 验真后推送
wv keymate run <64位hex或json文件> --db-dir "C:\Users\<user>\Documents\xwechat_files\<wxid>_xxxx\db_storage" --nas 192.0.2.10
```

> **加密原理与懒加载说明**：
> - 微信 4.x 数据库采用 SQLCipher 4 per-DB 随机 salt / HMAC 校验，且部分非活跃分库（如旧 `message_*.db`）仅在界面打开对应内容时才将密钥加载进内存。若提示 `unmatched` 分片，请在微信桌面端点击浏览对应会话/朋友圈/收藏后重新运行一次。
> - 历史冷备中的离线 `Backup.db`、`ChatPackage` 或缺少对应微信客户端实时内存环境的旧 `db_storage` 目录，无法脱离原客户端跨盘直接解密，需先在微信端完成「迁移与恢复」再执行抓取或直推。

### 方式 C：Web 密钥管家 / Inbox 文件导入
1. 点击顶部导航 **「同步」** 抽屉，可直接在文本框粘贴 64 位十六进制 `passphrase` 或 `all_keys.json` JSON 内容（或上传 `.json` / `.txt` 文件），服务端立即运行 SQLCipher 4 **Decrypt Judge** 校验并在通过后以 `0600` 权限落盘。
2. 将第三方工具导出的微信聊天记录（HTML / CSV / JSON 及其同级媒体目录）放入 `WV_DATA_DIR/inbox/`，引擎会自动识别并增量入库；若启用 `WV_ARCHIVE_RAW=1`，放入 `inbox/raw/` 的原始库会自动按日校验去重归档至 `raw-snapshots/`。

---

## 从 v1 无损迁移与历史数据维护

v2 对旧版 v1 `vault.db` 提供**严格只读**（`mode=ro`）的幂等迁移与数据维护命令（也可在 Web **「同步」** 管理流程中按需触发）：

```bash
# 1. 将置于 WV_DATA_DIR/vault.db 的 v1 数据库无损导入 v2（直接复用原有 media/ 目录）
docker exec wechat-vault /opt/wv-venv/bin/wv migrate-v1 --v1-db /data/vault.db --data-dir /data

# 2. 若旧版未绑定 wxid 的历史账号与新抓取的真实 wxid 为同一微信号，一键合并群聊/私聊并智能去重：
docker exec wechat-vault /opt/wv-venv/bin/wv merge-accounts --data-dir /data

# 3. 清洗历史遗留裸 XML 消息、补全引用/文件/链接卡片元数据并重建 FTS5 索引：
docker exec wechat-vault /opt/wv-venv/bin/wv repair-data --data-dir /data
```

所有 CLI 子命令完整列表：`wv serve` · `wv migrate-v1` · `wv sync`（支持 `--force`、`--no-media`） · `wv import` · `wv backup` · `wv keymate` · `wv key-daemon` · `wv merge-accounts` · `wv repair-data`。

---

## 离线导出与一致性冷备

### 1. 多种离线导出格式
点击任意会话右上角导出按钮，或顶部 **「导出」** 对全部记录执行流式导出：
- **离线 ZIP 完整归档包（推荐）**：含索引目录页 + 聊天 HTML + 独立媒体文件夹，解压后任意浏览器离线永久可看；
- **HTML 网页**（支持浏览器「打印 → 另存为 PDF」）及 **内嵌图片 base64 单文件 HTML**；
- **CSV 表格**（UTF-8 BOM，Excel / WPS 直开不乱码，已做公式字符安全转义）与 **纯文本 TXT**。

### 2. 每日在线一致性冷备
在 `deploy/.env` 中配置 `WV_COLD_DIR=/your/hdd/backup/path`：
- 每天 `WV_BACKUP_HOUR`（默认凌晨 `3` 点）或点击后台 **「备份加密库」**，通过 **SQLite Online Backup API** 安全拷贝处于 WAL 运行中的 `vault_v2.db`，同时增量镜像其余媒体/密钥资产，防止直接 `cp` 导致库损坏。

---

## 环境变量速查表

完整模板见 [env.example](./env.example) 与 [config.py](./src/wechat_vault/config.py)：

| 变量名 | 默认值 | 说明 |
| --- | --- | --- |
| `WV_DATA_DIR` | *(必填)* | 宿主机数据目录，映射至容器 `/data` |
| `WV_BIND_IP` | *(必填)* | 宿主机 `:8790` 绑定内网 IP |
| `WV_PASSWORD` | 空 | 可选：KasmVNC 微信侧车登录密码；留空为局域网免密 |
| `WV_PORT` | `8790` | Web 服务宿主机监听端口 |
| `WV_KASMVNC_PORT` / `_HTTPS_PORT` | `13000` / `13001` | KasmVNC 桌面侧车 HTTP / HTTPS 端口 |
| `WV_ALLOW_CIDRS` | `127.0.0.1/32,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16` | IP 白名单（`ip_in_any` 对无效 CIDR 默认拒绝） |
| `WV_TRUST_PROXY` | `0` | 仅当部署在受信任反向代理后时设为 `1`（取最右端 `X-Forwarded-For`） |
| `WV_COOKIE_SECURE` | `0` | HTTPS 部署时建议开启 `1` |
| `WV_AUTOSYNC` / `_POLL` / `_STABLE` | `1` / `30` / `15` | 自动增量同步开关与变更防抖周期（秒） |
| `WV_BACKUP_HOUR` / `WV_SYNC_COLD` | `3` / `1` | 每日冷备小时（`0–23` 或 `off`）及开关 |
| `WV_COLD_DIR` | 空 | 冷备宿主机绝对路径 |
| `WV_ARCHIVE_RAW` | `1` | 是否自动归档 `inbox/raw` 原始库快照 |
| `WV_TZ_OFFSET` | `8` | 时区偏移小时数（范围 `-12` ~ `14`） |
| `PUID` / `PGID` | `1000` / `1001` | 容器运行 UID/GID，需与宿主机挂载目录权限匹配 |

---

## 安全设计说明

- **默认内网隔离 + 鉴权会话**：内置 CIDR 白名单与 PBKDF2 密码哈希校验，使用 `HttpOnly` + `SameSite=Lax` Cookie 鉴权，并带登录失败 IP 速率限制（429 锁定）。
- **防 SSRF 与路径穿越**：远程表情与头像回源仅允许全局公网非多播 HTTP/HTTPS 地址并禁用系统代理、校验图片魔数；媒体读取、同步上传、v1 迁移与本地导入全面执行 `Path.resolve().relative_to()` 根目录隔离与单文件大小上限。
- **密钥零泄露日志**：`passphrase.json` 与 `all_keys.json` 原子写入并设为 `0600`；密钥守护进程与 CLI 输出对十六进制密钥做脱敏处理。

> **安全提示**：本系统定位为**个人家庭 / 私有内网环境下的归档阅览室**。切勿在未配置强密码与 HTTPS 反向代理的情况下将 `:8790` 或 `:13000` 直接映射至公网。

---

## 本地开发与全量测试

```bash
# 安装可编辑包及开发/浏览器测试依赖
pip install -e ".[dev]"
playwright install --with-deps chromium

# 语法编译校验
python -m compileall -q src tests

# 运行全量单测、安全测试与 Playwright 端到端浏览器测试
pytest -v tests
```

GitHub Actions 工作流（[.github/workflows/ci.yml](./.github/workflows/ci.yml)）在每次 `push` 到 `main` 与所有 `pull_request` 上自动执行上述完整检查与 E2E 测试。

---

## 免责声明与开源协议

1. **合法合规使用**：本工具仅限用于备份与整理**您本人合法拥有权限的个人微信聊天记录**；请严格妥善保管导出文件与密钥，勿将其用于任何侵犯他人隐私或违反相关法律法规的用途。
2. **开源协议**：本项目基于 [MIT License](./LICENSE) 开源。
