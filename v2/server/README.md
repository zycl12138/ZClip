# ZClip v2 轻量密文中转服务端（`zclip-server`）

`zclip-server` 是基于 Rust `axum` + `tokio` + 内置 SQLite（`rusqlite` bundled）实现的单二进制轻量自建中转与短期密文暂存服务端，用于跨网实时密文转发与离线设备短期补收。

## 安全边界

- **零明文接触**：服务端绝不持有设备身份私钥或内容解密密钥，不提供明文预览、解密或正文检索；日志与错误响应严禁夹带剪贴板正文、图片字节或实例接入密码。
- **绝不越权**：服务端不维护权威同步组成员名单、不批准成员加入、不扩大收件人范围，且暂存成功绝不伪造目标设备签名回执。
- **按唯一密文计费**：离线密文 Blob 按 `SHA-256` 摘要去重存储与计费，多目标共享同一密文不重复占用配额；超配额明确返回 HTTP `507 quota_full`，绝不静默删除未过期任务。

## 环境变量配置

| 变量名 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `ZCLIP_SERVER_INSTANCE_PASSWORD` | 是 | 无 | 自建实例接入密码（也兼容简写 `ZCLIP_SERVER_PASSWORD`），仅用于接入实例，不授予组权限 |
| `ZCLIP_SERVER_BIND_ADDR` | 否 | `0.0.0.0:8787` | HTTP / WebSocket 监听地址 |
| `ZCLIP_SERVER_UDP_BIND_ADDR` | 否 | 与 `ZCLIP_SERVER_BIND_ADDR` 相同 | 内置 UDP STUN（RFC 5389）与 `ZCP1` 地址反射监听地址；设为 `off` / `none` / `disabled` 时关闭 |
| `ZCLIP_SERVER_PUBLIC_STUN_ADDR` | 否 | 空（回退返回实际监听地址） | 可选：容器/NAT 部署时在 `/healthz` 对外返回的公网可访问 UDP STUN 地址（如 `relay.example.com:8787`）；未设置时返回内置 UDP 实际监听地址 |
| `ZCLIP_SERVER_DATA_DIR` | 否 | 空（纯内存模式） | 持久化目录；配置后 SQLite 存入 `zclip-server.db`，密文落盘 `blobs/<digest_hex>.bin` |
| `ZCLIP_SERVER_MAX_GROUPS` | 否 | `10` | 实例最大活跃暂存同步组数 |
| `ZCLIP_SERVER_MAX_STAGED_EVENTS_PER_GROUP` | 否 | `1000` | 单组最大活跃暂存事件数 |
| `ZCLIP_SERVER_STAGING_RETENTION_MS` | 否 | `604800000`（7 天） | 服务端暂存最大保留时长（毫秒，不超过事件自身过期时间） |
| `ZCLIP_SERVER_MAX_GROUP_BLOB_BYTES` | 否 | `536870912`（512 MiB） | 单组唯一密文容量上限（字节） |
| `ZCLIP_SERVER_MAX_INSTANCE_BLOB_BYTES` | 否 | `5368709120`（5 GiB） | 实例总唯一密文容量上限（字节） |
| `ZCLIP_SERVER_MAX_RELAY_FILE_BYTES` | 否 | `52428800`（50 MiB） | 跨网中转单次文件分块暂存总大小上限（字节，必须大于 0） |
| `ZCLIP_SERVER_CLEANUP_INTERVAL_SECS` | 否 | `300` | 后台过期挑战、会话、配对、暂存任务与孤儿密文清理周期（秒） |
| `RUST_LOG` | 否 | `info` | 日志过滤级别 |

## Docker Compose 一键部署

在 `v2/server` 目录下执行：

```sh
ZCLIP_SERVER_INSTANCE_PASSWORD='请替换为高强度随机密码' \
  docker compose -f compose.yaml up -d --build
```

验证服务健康状态：

```sh
curl -fsS http://127.0.0.1:8787/healthz
```

> 生产环境公网部署建议在前端挂载 Caddy 或 Nginx 终结 TLS 1.3（HTTPS / WSS），并将容器 TCP 端口限制为 `127.0.0.1:8787:8787/tcp`，同时保留 `8787:8787/udp` 对外暴露以支持内置 UDP STUN / 地址反射辅助跨网 P2P 打洞。

## 本地源码运行与测试

在 `v2/` 目录执行：

```sh
# 静态检查与全量单元/集成测试
cargo fmt --check
cargo clippy -p zclip-server --all-targets -- -D warnings
cargo test -p zclip-server

# 本地启动（持久化至 ./data）
ZCLIP_SERVER_INSTANCE_PASSWORD='dev-password' \
ZCLIP_SERVER_DATA_DIR='./data' \
  cargo run -p zclip-server
```

## 核心接口一览（复用 `zclip_protocol::relay`）

- `GET /healthz`：轻量健康状态与基础计数（在线路由数、待补收任务数、协议版本 `zclip/v2`、内置 UDP STUN 状态及监听地址、`max_relay_file_bytes` 上限）。
- `POST /v1/auth/begin`、`POST /v1/auth/finish`：实例密码校验 + Ed25519 域分离挑战验签换取 24h 会话令牌。
- `POST /v1/pairing/session`、`POST /v1/pairing/exchange`：最长 10 分钟跨网配对有限引导会话与不透明材料交换（单条 ≤ 32 KiB）。
- `POST /v1/events/stage`、`PUT /v1/blobs/{digest}`：离线暂存登记、配额校验与 SHA-256 强制完整性核验上传。
- `POST /v1/files/stage`：跨网文件加密分块批量暂存登记（强制校验源端 Ed25519 签名、同 `event_id` 累计 `max_relay_file_bytes` 上限、组/事件数与唯一密文配额，按目标登记下载权限，已存在分块免重复上传）。
- `POST /v1/backfill`、`GET /v1/blobs/{digest}`：按精确 `target_membership_id` 隔离分页补收与下载权限核验（校验入组身份设备归属，覆盖普通剪贴板密文与跨网文件加密分块）。
- `POST /v1/receipts`、`POST /v1/cancel`：目标签名回执确认与精确任务取消（同步撤销对应文件分块授权并回收孤儿密文，同时尝试在线转发）。
- `GET /v1/ws`：二进制 CBOR `RelayWsFrame` 实时密文中转通道（仅接受 `x-zclip-session` 请求头鉴权，杜绝反代访问日志泄露会话令牌；内置 30s Ping 心跳与 75s 僵尸连接清理；`BindRoute` 强制校验设备归属防路由劫持；`P2pSignal` 强制校验连接路由绑定、身份一致性与 Ed25519 签名后再转发）。
- 内置 UDP STUN / 地址反射服务（默认同端口 UDP，内置按源 IP 分桶限流）：兼容标准 RFC 5389 STUN Binding Request（返回 `XOR-MAPPED-ADDRESS`，支持 IPv4/IPv6）与 ZClip `ZCP1` 轻量反射探针。

## 预构建 GHCR 镜像拉取

仓库已配置 `.github/workflows/docker-server.yml`，每次发布 `v*` 标签或更新 `main` 分支服务端相关代码时，会自动构建并推送支持 `linux/amd64` 与 `linux/arm64` 的多架构镜像至 GitHub Container Registry（`ghcr.io/zycl12138/zclip-server`），并附带容器级 `/healthz` 冒烟验证。

无需本机安装 Rust 工具链，直接在 `v2/server` 目录拉取预构建镜像启动：

```sh
ZCLIP_SERVER_INSTANCE_PASSWORD='请替换为高强度随机密码' \
  docker compose -f compose.yaml pull && \
ZCLIP_SERVER_INSTANCE_PASSWORD='请替换为高强度随机密码' \
  docker compose -f compose.yaml up -d
```

如需固定特定版本或切换私有镜像源，可通过 `ZCLIP_SERVER_IMAGE` 覆盖默认镜像名：

```sh
ZCLIP_SERVER_IMAGE='ghcr.io/zycl12138/zclip-server:v0.0.1' \
ZCLIP_SERVER_INSTANCE_PASSWORD='请替换为高强度随机密码' \
  docker compose -f compose.yaml up -d
```

若希望从当前仓库本地源码重新构建（自动应用 `v2/.dockerignore` 压小上下文），追加 `--build` 即可：

```sh
ZCLIP_SERVER_INSTANCE_PASSWORD='请替换为高强度随机密码' \
  docker compose -f compose.yaml up -d --build
```

## Caddy 一键自动 HTTPS/WSS 公网部署

仓库提供开箱即用的 `compose.caddy.yaml` 与 `Caddyfile`，内置 `caddy:2-alpine` 自动申请并续签 Let's Encrypt / ZeroSSL 的 TLS 1.3 HTTPS/WSS 证书：

- **最小公网端口暴露**：仅向公网开放 `80/tcp`（ACME 证书签发与跳转）、`443/tcp`（HTTPS 与 `/v1/ws` WSS）与 `8787/udp`（内置 STUN / NAT 反射打洞）；`zclip-server` 的 `8787/tcp` 仅在内部 Docker 网络向 Caddy 开放；
- **自动宣告公网 STUN**：`compose.caddy.yaml` 自动向服务端注入 `ZCLIP_SERVER_PUBLIC_STUN_ADDR=${ZCLIP_DOMAIN}:8787`，跨网客户端请求 `/healthz` 即可发现公网打洞地址；
- **反代安全与大文件兼容**：`Caddyfile` 已针对 `/v1/ws` 保持 WebSocket 长连接零缓冲透传，在访问日志中强制剔除 `X-Zclip-Session` / `X-Zclip-Upload-Token` / `Authorization` / `Cookie` 等敏感头，并将请求体上限配置为 `64MB` 以兼容 50 MiB 文件分块与常规上传。

### 启动步骤

1. 将域名（例如 `relay.example.com`）的 `A` / `AAAA` 记录解析至服务器公网 IP，并在防火墙/安全组放行 `80/tcp`、`443/tcp`、`8787/udp`；
2. 在 `v2/server` 目录执行一键启动：

```sh
ZCLIP_DOMAIN='relay.example.com' \
ZCLIP_SERVER_INSTANCE_PASSWORD='请替换为高强度随机密码' \
  docker compose -f compose.caddy.yaml up -d
```

3. 验证自动 HTTPS 与公网 STUN 宣告是否就绪：

```sh
curl -fsS https://relay.example.com/healthz
```

客户端（桌面端、CLI 与移动端）随后直接将中转地址配置为 `https://relay.example.com` 即可（WebSocket 自动沿同域名升级为 `wss://relay.example.com/v1/ws`）。

## 公网零信任安全接入与运维指南（6 层纵深防御）

除上述基础部署外，`zclip-server` 现已内置完整的公网零信任防护体系，适合长期公网托管或经跳板机安全反代接入家里的内网服务端：

### 1. 鉴权模式与新增安全环境变量

| 变量名 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `ZCLIP_SERVER_AUTH_MODE` | 否 | 配置了密码时为 `hybrid`，未配置密码时为 `allowlist` | 准入模式：`allowlist`（严格设备白名单，**无需实例密码即可启动**）/ `hybrid`（已入白名单设备免密，新设备支持注册码、配对或密码准入）/ `password`（每次校验密码） |
| `ZCLIP_SERVER_PASSWORD_PREVIOUS` | 否 | 空 | 密码轮换过渡期旧密码（过渡期同时接受新旧密码的零明文证明，轮换完后清空） |
| `ZCLIP_SERVER_TRUSTED_PROXIES` | 否 | 空（不信任任何代理头） | 可信反代来源 CIDR 列表（逗号分隔，支持 IPv4/IPv6，例如 `10.10.10.1/32,100.64.0.0/10`） |
| `ZCLIP_SERVER_PROXY_SECRET` | 否 | 空 | 可选双因子反代鉴权密钥；配置后仅当直连 IP 命中 `TRUSTED_PROXIES` 且请求头 `X-Zclip-Proxy-Auth` 常量时间匹配时才提取 `X-Real-IP` / `X-Forwarded-For` |
| `ZCLIP_SERVER_ALLOWED_GROUPS` | 否 | 空（放行任意组） | 可选同步组白名单（逗号分隔 32 位十六进制 `GroupId`），配置后仅放行指定同步组 |
| `ZCLIP_SERVER_ALLOW_PEER_INVITE_ENROLL` | 否 | `true` | 是否允许已授权老设备通过跨网配对引导单次自动准入 1 台新设备 |
| `ZCLIP_SERVER_MAX_WS_PER_IP` | 否 | `16` | 单真实源 IP 允许的最大活跃 WebSocket 连接数 |
| `ZCLIP_SERVER_MAX_WS_PER_DEVICE` | 否 | `4` | 单设备允许的最大活跃 WebSocket 连接数 |
| `ZCLIP_SERVER_MAX_CONCURRENT_BLOB_UPLOADS` | 否 | `4` | 全局并发流式密文 Blob 上传许可上限 |
| `ZCLIP_SERVER_BLOB_UPLOAD_TIMEOUT_SECS` | 否 | `60` | 单次流式密文 Blob 上传超时时间（秒） |

> **核心零信任约束**：
> - `GET /healthz` 现仅返回最小化 `{"status":"ok"}`，不再公开协议版本、路由数、暂存任务数或 STUN 地址；
> - 所有 `/v1/*` 路由（含 WebSocket）统一拦截携带 `Origin` 请求头的浏览器跨域与 CSWSH 请求（返回 `403 origin_forbidden`）；
> - 认证全程采用 1-RTT 临时 X25519 + 双向 Ed25519 + 零明文证明，任何密码、注册码或会话 PoP MAC 密钥绝不以明文出现在网络报文中；
> - 所有已认证 HTTP 请求与 `/v1/ws` 握手均须携带 `X-Zclip-Session`、`X-Zclip-Ts`（±120 秒窗口）与 `X-Zclip-Mac`（PoP HMAC-SHA256，绑定规范 `/v1/...` 路径，兼容跳板机秘密子路径剥离）；
> - 磁盘模式下 `PUT /v1/blobs/{digest}` 先完成零体读取 PoP 与令牌鉴权，再按 64 KiB 流式写入 `.tmp-*` 并原子重命名落盘，单次 32 MiB 密文上传内存峰值恒定在百 KiB 级。

### 2. 本地离线管理 CLI（零公网管理面）

服务端不开放任何公网管理 HTTP 接口，所有白名单与注册码管理均在本机或 `docker exec` 中离线操作 `ZCLIP_SERVER_DATA_DIR`：

```sh
# 1. 查看服务端 Ed25519 长期公钥与短指纹（供客户端 TOFU/指纹钉扎核对）
docker exec zclip-server zclip-server admin info

# 2. 签发一次性/限时设备注册码（数据库仅存哈希，明文仅本次输出）
docker exec zclip-server zclip-server admin token create --ttl 15m --uses 1 --label "我的笔记本"

# 3. 列出所有已授权与已吊销设备
docker exec zclip-server zclip-server admin devices

# 4. 手动批准设备或解除已吊销状态
docker exec zclip-server zclip-server admin approve <device_id_hex> --label "备用手机"

# 5. 吊销设备（正在运行的服务端将在 ≤ 2 秒内自动踢掉其活跃 WS 连接并阻断后续请求）
docker exec zclip-server zclip-server admin revoke <device_id_hex>
```

### 3. 跳板机 Caddy v2 秘密子路径安全接入

如服务端运行于家中 NAS / 内网服务器，并通过 WireGuard / Tailscale 组网挂载在公网跳板机之后：

1. 在内网主机启动 `compose.yaml`，将 `ZCLIP_BIND_IP` 绑定至内网组网 IP（例如 `10.10.10.5`），设置 `ZCLIP_SERVER_AUTH_MODE=allowlist`、`ZCLIP_SERVER_TRUSTED_PROXIES=10.10.10.1/32`、`ZCLIP_SERVER_PROXY_SECRET=<高强度随机密钥>` 并保持 `ZCLIP_SERVER_UDP_BIND_ADDR=off`；
2. 将 [`Caddyfile.bastion.example`](Caddyfile.bastion.example) 复制到公网跳板机，替换为你的域名、随机秘密子路径（`/zc-<随机前缀>/*`）、反代密钥与内网目标地址；
3. 客户端中转地址直接填写 `https://relay.example.com/zc-<随机前缀>`，首次连接核对 `admin info` 输出的服务端公钥短指纹即可完成零信任钉扎接入。

