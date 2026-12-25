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
| `ZCLIP_SERVER_DATA_DIR` | 否 | 空（纯内存模式） | 持久化目录；配置后 SQLite 存入 `zclip-server.db`，密文落盘 `blobs/<digest_hex>.bin` |
| `ZCLIP_SERVER_MAX_GROUPS` | 否 | `10` | 实例最大活跃暂存同步组数 |
| `ZCLIP_SERVER_MAX_STAGED_EVENTS_PER_GROUP` | 否 | `1000` | 单组最大活跃暂存事件数 |
| `ZCLIP_SERVER_STAGING_RETENTION_MS` | 否 | `604800000`（7 天） | 服务端暂存最大保留时长（毫秒，不超过事件自身过期时间） |
| `ZCLIP_SERVER_MAX_GROUP_BLOB_BYTES` | 否 | `536870912`（512 MiB） | 单组唯一密文容量上限（字节） |
| `ZCLIP_SERVER_MAX_INSTANCE_BLOB_BYTES` | 否 | `5368709120`（5 GiB） | 实例总唯一密文容量上限（字节） |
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

> 生产环境公网部署建议在前端挂载 Caddy 或 Nginx 终结 TLS 1.3（HTTPS / WSS），并将容器端口限制为 `127.0.0.1:8787:8787`。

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

- `GET /healthz`：轻量健康状态与基础计数（在线路由数、待补收任务数、协议版本 `zclip/v2`）。
- `POST /v1/auth/begin`、`POST /v1/auth/finish`：实例密码校验 + Ed25519 域分离挑战验签换取 24h 会话令牌。
- `POST /v1/pairing/session`、`POST /v1/pairing/exchange`：最长 10 分钟跨网配对有限引导会话与不透明材料交换（单条 ≤ 32 KiB）。
- `POST /v1/events/stage`、`PUT /v1/blobs/{digest}`：离线暂存登记、配额校验与 SHA-256 强制完整性核验上传。
- `POST /v1/backfill`、`GET /v1/blobs/{digest}`：按精确 `target_membership_id` 隔离分页补收与下载权限核验。
- `POST /v1/receipts`、`POST /v1/cancel`：目标签名回执确认与精确任务取消（同步尝试在线转发）。
- `GET /v1/ws`：二进制 CBOR `RelayWsFrame` 实时密文中转通道（支持 `x-zclip-session` 请求头或 `?session=<hex>` 参数）。
