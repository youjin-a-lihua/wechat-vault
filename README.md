# WeChat Vault v2 · 微信数据方舟

> **开源、低内存、开箱即用、可 Docker 部署的个人微信聊天记录长期归档与阅读系统（v2.0 全新重构版）**

WeChat Vault v2 将加密的微信桌面端数据库（WeChat / Weixin 4.x `db_storage`）、`.dat` V2 / WxAM (`wxgf`) 原图、多片 SILK 语音、视频、附件、表情包、联系人头像以及第三方导出的聊天记录，统一归档到 **SQLite WAL + FTS5** 主库与结构化媒体目录中；提供**文库风高颜值 Web 阅览室**、**Docker 内置微信扫码自动抓密钥侧车**、**Windows 本机一键推送伴侣 (`keymate`)**、**多种离线导出**与**每日在线一致性冷备**。

---

## 目录

- [v1 → v2 核心重构亮点](#v1--v2-核心重构亮点)
- [系统架构与目录结构](#系统架构与目录结构)
- [手把手部署指南（Docker Compose）](#手把手部署指南docker-compose)
- [三种数据接入方式详解](#三种数据接入方式详解)
- [Web 阅览室使用指南](#web-阅览室使用指南)
- [从 v1 无损迁移与历史数据维护](#从-v1-无损迁移与历史数据维护)
- [离线导出与一致性冷备](#离线导出与一致性冷备)
- [环境变量完整速查表](#环境变量完整速查表)
- [重要注意事项与常见问题（FAQ）](#重要注意事项与常见问题faq)
- [安全设计说明](#安全设计说明)
- [本地开发与全量测试](#本地开发与全量测试)
- [免责声明与开源协议](#免责声明与开源协议)

---

## v1 → v2 核心重构亮点

| 维度 | v1 旧版 | v2 重构版 |
| --- | --- | --- |
| **运行架构** | 多脚本 + 双 venv + 宿主机冻结卷 | 单一 `wv serve` 常驻守护进程（FastAPI + AsyncIO 任务引擎），空闲约 **50–125 MB RAM** |
| **密钥获取与登录态** | 手工抓包 / 宿主机路径耦合，升级容器易断线 | **核心 + 微信侧车双容器解耦**；升级 `vault` 不断开 `wechat` 登录态；内置 `key-daemon` 自动扫进程内存 + **Decrypt Judge** 实时验真 |
| **Windows 直推 NAS** | 必须挂载 SMB/NFS 共享目录 | `tools/keymate-windows.ps1` / `wv keymate auto` 本地扫内存并通过局域网 HTTP 增量推库与密钥 |
| **全文检索** | 单纯 `LIKE` 全表扫描 | SQLite 外部内容 **FTS5 `trigram` 中文全文检索**（`>=3` 字符走 FTS5 覆盖全部 13 类文本/卡片/文件/转账消息，`<3` 字及纯媒体自动回落 `LIKE`） |
| **特色消息与媒体** | 缺头像、引用/表情包/原图缺失 | `.dat` V2 密钥校准解码、**WxAM (`wxgf`) HEVC 原图还原**、视频 (`local_type=43`)、多片语音 (`media_*.db`)、SHA-256 防重名文件、SSRF 安全表情与头像双键索引 |
| **前端体验** | 简陋列表页 | **文库风极简阅读室**：日/夜双色 + **6 套莫奈色卡**（青松/浅海/鸢尾/胭脂/麦穗/石墨）、媒体库视图、月历精准定位、移动端适配 & PWA |
| **安全与冷备** | 易因直接拷贝 WAL 损坏主库 | 基于 **SQLite Online Backup API** 的每日一致性冷备 + 原始库 `inbox/raw/` 幂等防重归档快照 |

---

## 系统架构与目录结构

```text
                ┌──────────────────────── Windows 本机 (可选) ─────────────────────────┐
                │  .\tools\keymate-windows.ps1 -NasHost 192.0.2.10 -IncludeMedia      │
                │    └─ 扫描微信进程内存 -> Decrypt Judge 验真 -> HTTP 直推库与密钥    │
                └──────────────────────────────────┬──────────────────────────────────┘
                                                   │ 局域网 HTTP 增量同步
                                                   ▼
┌───────────────────────────────────── Docker Host / NAS ─────────────────────────────────────┐
│                                                                                             │
│  ┌────────────────────────────────────┐        ┌─────────────────────────────────────────┐  │
│  │ vault (wechat-vault:v2)     :8790  │        │ wechat (wechat-vault-desktop:v2) :13000 │  │
│  │ • Web UI / REST API / SSE 实时推送 │        │ • 通过 --profile wechat 可选启动        │  │
│  │ • SQLCipher 4 流式 HMAC 验真解密   │  共享  │ • KasmVNC 官方 Linux 微信桌面           │  │
│  │ • .dat V2 / WxAM / SILK / 媒体解析 │◄──卷──►│ • s6 key-daemon 自动提取并 0600 落盘    │  │
│  │ • FTS5 检索 / ZIP 导出 / 在线冷备  │        │ • 独立生命周期：升级 vault 不掉微信登录 │  │
│  └─────────────────┬──────────────────┘        └─────────────────────────────────────────┘  │
│                    ▼                                                                        │
│       WV_DATA_DIR 宿主机数据目录 (/data)          WV_COLD_DIR 冷备目录 (/data-cold, 可选)    │
│       ├─ vault_v2.db (+ -wal/-shm)   主库         ├─ vault_v2.db   每日一致在线快照         │
│       ├─ media/                      已解码媒体   └─ media/wx_backup/... 等资产镜像         │
│       │   ├─ orig/ · xx/             缩略图与原图                                           │
│       │   ├─ video/ · voice/ · file/ 视频/语音/附件                                         │
│       │   ├─ emoji/ · avatars/       表情包/头像                                            │
│       │   └─ imported/               第三方导出媒体                                         │
│       ├─ wx_backup/                  passphrase.json · all_keys.json (0600) · status.json   │
│       ├─ plain_dbs/                  解密后的临时 SQLite 只读中间库                         │
│       ├─ inbox/                      放入 HTML/CSV/JSON 自动导入；inbox/raw/ 归档原始库     │
│       ├─ raw-snapshots/              按日期组织的原始库快照与 archive-index.json            │
│       ├─ logs/                       vault.log（自动轮转）                                  │
│       ├─ wechat-home/                侧车微信用户配置与聊天文件 (/config/xwechat_files)     │
│       └─ auth.json                   Web 登录密码哈希与持久化 Session Token                 │
└─────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 手把手部署指南（Docker Compose）

### 第 1 步：确认宿主机 UID/GID 与目录权限

在 NAS / Linux 宿主机终端查看当前用户 UID 与 GID：

```bash
id
# 示例输出：uid=1000(user) gid=1001(users)
```

记下 `uid` 和 `gid`，并创建数据目录（如果目录已存在，确保属主为该 `uid:gid`）：

```bash
mkdir -p /srv/wechat-vault
chown -R 1000:1001 /srv/wechat-vault
```

### 第 2 步：创建并修改 `deploy/.env`

```bash
git clone https://github.com/youjin-a-lihua/wechat-vault.git
cd wechat-vault/deploy
cp ../env.example .env
```

编辑 `deploy/.env`（常用核心项）：

```dotenv
# 1. 宿主机数据根目录（必须为绝对路径）
WV_DATA_DIR=/srv/wechat-vault

# 2. NAS 局域网私有 IP（绑定 :8790 仅允许内网访问，切勿绑定 0.0.0.0 暴露公网）
WV_BIND_IP=192.0.2.10

# 3. 可选：KasmVNC 微信桌面密码；留空表示内网免密码直接进入桌面，设置后开启 Basic Auth
WV_PASSWORD=

# 4. 宿主机运行权限（与第 1 步 `id` 输出保持一致）
PUID=1000
PGID=1001

# 5. 可选：冷备专用空目录（切勿与 WV_DATA_DIR 相同、嵌套或为其父目录！需提前 mkdir 并 chown 给 PUID:PGID）
WV_COLD_DIR=
```

### 第 3 步：启动服务

- **方式 1：仅启动轻量核心容器**（适合使用 Windows `keymate` 推送、或手动粘贴密钥/导入历史导出文件）：
  ```bash
  docker compose up -d
  ```
- **方式 2：同时启动内置微信桌面侧车**（推荐零基础用户，在网页里直接扫码登录微信、自动抓密钥并同步）：
  ```bash
  docker compose --profile wechat up -d
  ```

> **提示**：首次启动侧车时，若 `/data/wechat/opt/wechat/wechat` 尚未安装，桌面容器 `wechat-autostart` 会自动调用安装包完成初始化（取决于网络速度，可能需要 1–3 分钟）；随后可在方舟页面点击顶部显示器图标或直接访问 `http://192.0.2.10:13000` 看到微信二维码登录界面。

### 第 4 步：首次访问与安全初始化

浏览器访问 `http://192.0.2.10:8790`：
1. 首次进入会跳转 `/login` 初始化向导，请设置至少 8 位的阅览室访问密码（默认仅本机回环地址 `127.0.0.1`/`::1` 会显示「暂不设置，直接进入」按钮；局域网用户如需免密跳过，需显式设置 `WV_ALLOW_SKIP_SETUP=1`）。
2. 初始化配置写入 `WV_DATA_DIR/auth.json` 持久化保存，后续重建容器无需重新设置。
3. 如只想先快速验证核心归档流程，可将仓库自带的无隐私样例 [examples/sample_chat.json](./examples/sample_chat.json) 放入 `WV_DATA_DIR/inbox/`，再在 **「同步」→「仅导入导出文件」** 中触发导入。

---

## 三种数据接入方式详解

### 方式 A：NAS 内置微信桌面侧车扫码同步（最省心）

1. 确保已用 `docker compose --profile wechat up -d` 启动双容器。
2. 打开 `http://192.0.2.10:13000`（或在方舟顶部点击桌面图标），手机微信扫码登录桌面版微信。
3. **导入历史记录**：手机端进入 **微信 → 我 → 设置 → 通用 → 聊天记录迁移与备份 → 迁移 → 迁移到电脑微信**，选择需要归档的会话和全部时间范围传输至 NAS 侧车微信。
4. **全自动闭环**：
   - `wechat` 容器内嵌的 `svc-wv-keydaemon` 守护进程自动检查微信进程与 `db_storage`，一旦发现未验真分库即扫描内存并通过 **Decrypt Judge** 逐库校验，按账号命名空间写入 `/data/wx_backup/all_keys.json`（目录 `0700`、文件 `0600`，日志严格脱敏）。
   - `vault` 核心容器监听 `xwechat_files` 与密钥文件变化，在变更防抖（默认 `WV_AUTOSYNC_STABLE=15` 秒）后自动触发增量解密、消息入库、`.dat` V2 / WxAM 原图还原、语音转码、文件去重与表情/头像索引，并通过 SSE 实时在 Web 界面展示进度。

### 方式 B：Windows 本机已登录微信一键直推 NAS（无需打开侧车）

如果您的电脑（Windows 微信 4.x `xwechat_files`）中已经保留了完整的多年聊天记录，可跳过侧车，直接用本仓库附带的 `keymate` 工具从本机微信内存抓取已验真密钥并将加密库与媒体推送至 NAS：

1. **在 Windows 上运行微信并登录**，尽可能点击打开需要备份的会话或朋友圈/收藏夹，使微信将各 `.db` 分片密钥加载进内存。
2. 在仓库根目录执行（需 Python >= 3.11 环境并安装本项目依赖，详见 [本地开发与全量测试](#本地开发与全量测试)）：

```powershell
# 一键提取密钥 + 增量上传加密数据库与媒体文件 + 触发 NAS 同步
.\tools\keymate-windows.ps1 -NasHost 192.0.2.10 -IncludeMedia

# 若方舟已设置访问密码，建议通过 WV_PASSWORD 环境变量或交互输入（避免明文密码留在 PowerShell 命令行历史中；脚本退出时会自动清理临时环境变量）：
.\tools\keymate-windows.ps1 -NasHost 192.0.2.10 -IncludeMedia -Https

# 仅推送密钥，不上传文件（适合已通过其它方式拷贝了 xwechat_files 的场景）：
.\tools\keymate-windows.ps1 -NasHost 192.0.2.10 -KeysOnly
```

也可直接调用 `wv keymate` 子命令：

```powershell
# 探测本机微信数据目录
wv keymate discover

# 自动提取 + 推数据 + 推密钥 + 触发同步（等价于上方 PowerShell 脚本）
wv keymate auto --nas 192.0.2.10 --include-media

# 若已持有 64 位 hex passphrase 或 all_keys.json：本地逐库验真并推送到 NAS
wv keymate run path\to\all_keys.json --db-dir "C:\Users\<user>\Documents\xwechat_files\<wxid>_xxxx\db_storage" --nas 192.0.2.10

# 仅在本地提取或校验密钥而不推送
wv keymate extract --out .\local_keys
wv keymate verify .\local_keys\all_keys.json --db-dir "C:\Users\<user>\Documents\xwechat_files\<wxid>_xxxx\db_storage"
```

### 方式 C：Web 密钥管家手动导入 / 第三方导出入库 (`inbox/`)

1. **Web 手工录入密钥**：在页面顶部导航点击 **「同步」**，可在密钥管理文本框中粘贴：
   - 64 位十六进制 `passphrase` 字符串，或
   - 完整的 `all_keys.json` JSON 内容（或点击「上传 JSON 文件」选择 `.json` / `.txt`）。
   服务端会实时运行 Decrypt Judge 验证至少一个数据库可解开后再落盘，并将新旧密钥合并保存。
2. **第三方导出文件导入 (`inbox/`)**：将其他工具导出的聊天记录（`.html` / `.htm` / `.csv` / `.json` 及其相对路径引用到的图片、视频、`.dat` 附件文件夹）拷贝到 `WV_DATA_DIR/inbox/` 下（也可在 Web 点击触发导入），引擎自动轮询（默认 60s）并去重入库。
3. **原始加密库自动留档 (`inbox/raw/`)**：启用 `WV_ARCHIVE_RAW=1` 后，放入 `WV_DATA_DIR/inbox/raw/` 的原始 `.db` / `.dat` 文件会在记录原始 `mtime` 后按 SHA-256 去重移入 `raw-snapshots/YYYY-MM-DD/`。

---

## Web 阅览室使用指南

- **文库风双模与莫奈色卡**：右上角可切换浅色 / 深色模式（登录页同步记忆用户偏好）以及 **6 套莫奈色卡**（青松、浅海、鸢尾、胭脂、麦穗、石墨）。
- **多账号与群/私聊切换**：右上角头像可切换全部账号或单个微信号；左侧栏支持按「全部 / 群聊 / 私聊」过滤与「最近 / 条数 / 名称」排序，并实时展示好友与群头像（自动兼容微信号与昵称双键查找）。
- **微信特色消息呈现**：完整解析并展示 **引用回复气泡**（点击/查阅上下文）、**图片缩略图与 WxAM 高清原图切换（灯箱查看）**、**视频播放**、**语音播放**、**附件下载**、**公众号/链接卡片**、**小程序**、**位置**、**名片**、**转账/红包**与清理后的系统提示。
- **精细化定位与全文检索**：
  - 顶部全局搜索（快捷键 `Ctrl/⌘ + K`）：支持按范围（当前会话/全部）、类型芯片与时间快捷筛选全文搜词，点击搜索结果直接跳转定位到原始上下文附近并高亮闪烁；
  - 会话内右上角支持 **「回到最顶部 / 最新消息」**、**「按日历 / 按天列表定位」**、**「当前加载页内高亮查找」** 与 **「类型标签过滤（全部/图片/视频/文件/引用/链接）」**。
- **媒体与文件库**：顶部切换 **「媒体库」**（手机端位于底部导航栏），支持跨全部或当前会话集中瀑布流浏览图片（标有「原图」角标）、视频网格与文件列表（支持原文件名下载与一键回跳原聊天位置）。

---

## 从 v1 无损迁移与历史数据维护

如果您此前使用过 WeChat Vault v1（存有旧版 `vault.db` 与 `media/` 目录），可按以下步骤平滑升级，**绝不修改或破坏原始 `vault.db`**：

1. 将旧版 `vault.db` 拷贝到 v2 的 `WV_DATA_DIR/` 下（若原有旧 `media/` 文件夹亦保留在 `WV_DATA_DIR/media/`，v2 会直接复用）。
2. 执行严格只读（`mode=ro`）的幂等迁移命令：
   ```bash
   docker exec wechat-vault /opt/wv-venv/bin/wv migrate-v1 --v1-db /data/vault.db --data-dir /data
   ```
   *(当前版本通过上述 CLI 命令或受限接口 `POST /api/jobs/migrate-v1` 执行迁移，网页端暂不内置 v1 迁移表单；接口安全限制仅允许迁移 `WV_DATA_DIR` 目录内的 `.db` 文件)*
3. **合并旧账号与新导入账号**：若发现同一群聊在 v1 旧数据（未绑定 `wxid`）与 v2 新扫入的 `wxid` 账号下拆成两个独立会话，执行：
   ```bash
   docker exec wechat-vault /opt/wv-venv/bin/wv merge-accounts --data-dir /data
   ```
   该工具会自动合并同会话，并按发送者（区分群成员）、时间戳与消息类型智能配对去重，保留更完整的媒体路径与扩展字段后自动重建 FTS5 索引。
4. **修复历史裸 XML / 补全引用与文件名元数据**：
   ```bash
   docker exec wechat-vault /opt/wv-venv/bin/wv repair-data --data-dir /data
   ```
5. **需要全量强制重新解密或重新关联媒体时**：
   ```bash
   docker exec wechat-vault /opt/wv-venv/bin/wv sync --data-dir /data --force
   ```

所有内置 CLI 子命令一览：
`wv serve` · `wv migrate-v1` · `wv sync`（支持 `--force`、`--no-media`） · `wv import` · `wv backup` · `wv keymate`（支持 `--https`） · `wv key-daemon` · `wv merge-accounts`（支持 `--dry-run`） · `wv repair-data` · `wv hash-password`。

---

## 离线导出与一致性冷备

### 1. 多格式流式导出
点击会话工具栏的导出按钮（针对单个会话）或顶部导航 **「导出」**（针对全部账号/当前账号）：
- **离线 ZIP 完整归档包（推荐）**：内置导航目录页 + 聊天静态 HTML + 本地 `/media/` 媒体文件夹，解压后可在任意无网环境长期浏览器打开；**未在本地留存的媒体或外部 HTTP(S) 媒体链接不会写入离线包**，会替换为占位提示并在首页底部统计缺失数量。
- **HTML 网页**（在新标签页渲染，方便使用浏览器 `打印 → 另存为 PDF`）与 **内嵌图片 base64 单文件 HTML**；
- **CSV 表格**（自带 UTF-8 BOM 防 Excel/WPS 乱码，且对 `= + - @ \t \r` 前导符自动转义防止 CSV 公式注入）与 **纯文本 TXT**。

### 2. 每日一致性冷备
在 `deploy/.env` 中设置 `WV_COLD_DIR=/your/hdd/backup/wechat-vault-cold`：
- 容器每天在 `WV_BACKUP_HOUR`（默认凌晨 `3` 点）自动运行，或由用户在后台面板点击 **「备份加密库」** 手动触发；
- 若未配置 `WV_COLD_DIR`，点击「备份加密库」会显示 **「已跳过 / 未启用冷备」**，不会生成快照；若部分文件复制失败，任务会标为 **「部分完成」** 且当天可重试。
- 主库 `vault_v2.db` 严格通过 **SQLite Online Backup API** 创建事务一致性快照（自动清理残留 `-wal`/`-shm` 并校验禁止覆盖活动主库）；其余资产增量镜像并以 `.wv-cold-backup.json` 标记管理范围，**仅清理此前由方舟写入的旧副本，不会误删无关文件**；且冷备目录必须为空或已含方舟标记、不得与 `WV_DATA_DIR` 相同或存在父子嵌套关系。
- **隔离恢复演练（区分离线 ZIP 阅读包与冷备恢复目录）**：将冷备目录完整复制到新的空目录作为 `WV_DATA_DIR`，用新端口启动另一个核心容器，确认原密码可登录、历史消息可搜索且本地媒体可正常打开，再视为完成一次有效备份验证。
- **SQLite WAL 说明**：解密流程读取各加密库的**主 `.db` 文件**；若微信客户端有尚未 checkpoint 刷回主库的最新事务，需等待源端完成 checkpoint 后下一轮同步才会入库。

---

## 环境变量完整速查表

完整示例参见 [env.example](./env.example)，解析逻辑参见 [config.py](./src/wechat_vault/config.py)：

| 变量名 | 默认值 | 说明 |
| --- | --- | --- |
| `WV_DATA_DIR` | *(必填)* | 宿主机主数据目录，挂载到容器 `/data` |
| `WV_BIND_IP` | *(必填)* | 宿主机 `:8790` 监听网卡 IP（请填 NAS 内网 IP） |
| `WV_PASSWORD` | 空 | 可选：KasmVNC 微信桌面密码；设值启用 Basic Auth，留空免密进桌面 |
| `WV_PORT` | `8790` | Web 服务映射到宿主机的端口 |
| `WV_KASMVNC_PORT` / `_HTTPS_PORT` | `13000` / `13001` | 微信桌面侧车 KasmVNC HTTP / HTTPS 端口 |
| `WV_DESKTOP_USER` | `vault` | 开启桌面密码时的 KasmVNC 用户名 |
| `WV_COLD_DIR` | 空 | 宿主机冷备路径，设值后映射到 `/data-cold` |
| `WV_CONFIG_DIR` | `${WV_DATA_DIR}/wechat-home` | 微信桌面侧车持久化配置与缓存目录 (`/config`) |
| `PUID` / `PGID` | `1000` / `1001` | 容器进程 UID / GID |
| `WV_ALLOW_CIDRS` | `127.0.0.1/32,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7,fe80::/10` | 允许访问的源 IP 网段白名单（设为空则仅放行本机回环；任一条目非法即全部拒绝 fail-closed） |
| `WV_ALLOW_SKIP_SETUP` | `0` | 是否允许非本机回环地址跳过首次密码设置（默认仅本机可跳过） |
| `WV_TRUST_PROXY` | `0` | 设 `1` 时启用反代头（取 `X-Forwarded-For` 最右端可信跳） |
| `WV_COOKIE_SECURE` | `0` | 仅当部署在全站 HTTPS 后时设 `1` |
| `WV_TOKEN_TTL_DAYS` | `7` | Web 登录 Cookie 有效期（天，下限 1 小时） |
| `WV_PASSWORD_HASH` / `WV_SECRET` | 空 | 可选预置哈希（推荐用 `wv hash-password` 生成不含 `$` 的 `pbkdf2_sha256:600000:...` 格式；若含 `$` 请用单引号包裹）与签名密钥 |
| `WV_TZ_OFFSET` | `8` | 时区偏移小时数（范围 `-12` ~ `14`） |
| `WV_AUTOSYNC` | `1` | 是否开启后台自动检测同步（`1`/`0`） |
| `WV_AUTOSYNC_POLL` | `30` | 检测微信数据库/密钥变化轮询间隔（秒） |
| `WV_AUTOSYNC_STABLE` | `15` | 检测到变更后的防抖等待秒数 |
| `WV_INBOX_POLL` | `60` | `inbox/` 导出目录轮询间隔（秒） |
| `WV_BACKUP_HOUR` | `3` | 每日自动冷备触发小时（`0–23`，填 `off` 关闭） |
| `WV_SYNC_COLD` / `WV_ARCHIVE_RAW` | `1` / `1` | 是否启用每日冷备 / `inbox/raw/` 原始库留存归档 |
| `WV_LOG_LEVEL` | `INFO` | 日志级别（`DEBUG` / `INFO` / `WARNING` / `ERROR`） |

---

## 重要注意事项与常见问题（FAQ）

### 1. 为什么部分分库密钥抓取提示 `unmatched`（例如某些年份的 `message_3.db`）？
微信 4.x 采用按需懒加载策略，只有当您在微信客户端里打开过对应会话、朋友圈或收藏时，客户端才会把该分库的 AES 密钥解密装载到进程内存中。
- **解决办法**：在侧车微信（或 Windows 微信）中点击进入那几个暂无消息的群/好友聊天翻看一两屏，等待十几秒或重新执行 `wv keymate auto`，即可把剩余分片密钥补全（系统采用 `merge_keys=True` 增量合并，不会覆盖已抓到的密钥）。

### 2. 我电脑各个硬盘里以前备份的老版本 `Backup.db`、`MSG0.db`、`ChatPackage` 或单独拷贝出来的旧 `db_storage`，能直接扔进方舟解码吗？
**不能直接跨设备/脱离客户端离线暴力解码。** 原因在于微信 4.x（SQLCipher 4）每个 `.db` 都使用随机 16 字节 salt 与强派生密钥，并做整页 HMAC-SHA512 校验，必须由当时实际持有对应密钥状态的微信客户端内存读取或持有一致的 64 位 `passphrase` 才能解开；`Backup.db` / `ChatPackage` 是微信手机备份私有容器格式，同样受加密保护。
- **正确做法**：先把这些历史备份恢复进正常登录的电脑版微信（或通过手机恢复到电脑/侧车微信），再运行 `keymate` 或侧车 `key-daemon` 提取密钥并导入方舟。

### 3. 为什么有些图片显示成功、少数原图/表情或历史文件无法加载？
- **WxAM 原图依赖 `ffmpeg`**：官方 Docker 镜像已预装 `ffmpeg` 负责 `wxgf` (HEVC) 原图转码；若在宿主机源码裸跑，请确保系统已安装 `ffmpeg` 且在 `PATH` 中。
- **语音转码依赖 `pilk`**：官方 Docker 镜像已内置编译好的 `pilk==0.2.4`；本地 Windows/Linux 研发环境需安装可选依赖 `pip install -e ".[voice]"` 才支持 `.silk` 转 `.wav`。
- **微信自身缓存限制**：部分早期聊天里的图片原图或文件若在原始微信客户端里就未下载到本地（微信显示「文件已过期或已被清理」），方舟无法凭空找回，界面与媒体库会友好标示「本地未留存」。

### 4. 容器启动报错 `PermissionError: '/data/...'` 怎么办？
确认两点：
1. `deploy/.env` 中的 `PUID` 和 `PGID` 与宿主机 `WV_DATA_DIR` 目录属主一致；
2. 不要手动以纯 `root` 身份在宿主机直接执行写入 `/data` 的调试脚本；`wechat` 侧车中的 `s6-wv-keydaemon` 已内置 `_chown_if_root()` 自动对齐 `PUID:PGID` 属主。

### 5. `wechat` 侧车安全与反向代理配置注意事项
- `wechat` 侧车容器已改用 **`bridge` 网络**并严格绑定至 `${WV_BIND_IP}:13000` / `:13001`（`CAP_SYS_PTRACE` 与 `seccomp=unconfined` 仅作用于同容器内读取微信进程内存）：
  - 若 NAS 仅处家庭或受控局域网，可保持 `WV_PASSWORD=` 留空方便免密扫码；
  - **一旦设置 `WV_PASSWORD`，请使用 `https://<WV_BIND_IP>:13001` 访问侧车桌面**（避免 Basic Auth 明文传输）；且切勿将 `:13000` / `:13001` / `:8790` 直接映射暴露到公网！
  - `.env` 中若密码或密钥含 `$` 符号，请用单引号包裹（例如 `WV_PASSWORD='p$ssword'`），防止 Docker Compose 展开截断。
- 若通过 Nginx / Caddy 反代提供公网 HTTPS 访问：务必在反代上启用全站认证/TLS，将 `WV_TRUST_PROXY=1`、`WV_COOKIE_SECURE=1` 开启，并确保反代正确追加客户端 IP 到 `X-Forwarded-For`（方舟默认取 `X-Forwarded-For` 最右一跳可信 IP）。

### 6. 如何升级方舟而不掉微信登录态？
先在仓库根目录拉取目标版本代码，再在 `deploy/` 目录本地重建核心镜像并仅重建 `vault` 容器：

```bash
git pull origin main
cd deploy
docker compose build vault
docker compose up -d --no-deps vault
```

只要不重建或重置 `wechat` 容器和 `WV_CONFIG_DIR`（`wechat-home`），微信桌面版登录态与聊天缓存会一直保持在线。

---

## 安全设计说明

- **内网白名单 + 登录限流**：Middleware 严格校验 `WV_ALLOW_CIDRS`（无效 CIDR 默认全部拒绝），Web 密码经 PBKDF2-HMAC-SHA256 哈希存储，Session Cookie 设 `HttpOnly` + `SameSite=Lax`，连续失败登录触发基于 IP 的 429 限流锁定。
- **SSRF 与目录越界防护**：远程抓取微信表情包与头像 URL 时，先校验仅允许公网全局单播 IPv4/IPv6（显式拦截私网、回环及多播地址）、禁用 `urllib` 系统代理并校验证书跳转目标与图片魔数；`/media/` 下载、`/api/jobs/migrate-v1`、`/api/sync/upload-file` 及 `importer` 全部强制 `Path.resolve().relative_to()` 根目录隔离与文件体积限制。
- **密钥零明文日志**：密钥落盘强设 `0600` 权限，所有 CLI 报错与状态汇报对 64/96 位十六进制密钥自动脱敏。

---

## 本地开发与全量测试

```bash
# 创建虚拟环境并安装核心 + 开发/测试依赖（含 Playwright）
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
playwright install --with-deps chromium

# 如需本地测试 SILK 语音解码：
# pip install -e ".[voice]"

# 字节码编译检查
python -m compileall -q src tests

# 运行全部单元测试、安全回归、数据库 FTS5 迁移测试与浏览器端到端 E2E 测试
pytest -v tests
```

GitHub Actions 工作流（[.github/workflows/ci.yml](./.github/workflows/ci.yml)）在每次推送 `main` 分支和创建 Pull Request 时自动执行上述完整编译与测试套件。

---

## 免责声明与开源协议

1. **合法合规使用**：本工具仅用于帮助个人整理、长期备份和离线查阅**本人合法拥有访问权限的微信聊天记录**；请严格妥善保存导出的明文数据、归档包与密钥文件，切勿用于任何未经授权获取他人隐私数据或违反法律法规的用途。
2. **数据安全提示**：任何软件系统均存在不可预见风险，建议在运行清理或重大版本迁移前保留一份原始加密库与旧库的只读备份。
3. **开源协议**：本项目基于 [MIT License](./LICENSE) 开源。
