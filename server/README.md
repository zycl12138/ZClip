# ZClip 服务端骨架

Go 模块化单体，当前仅可启动 HTTP 进程并返回健康状态，未连接客户端、SQLite 或任何业务模块。

```sh
go run ./cmd/zclip-server
curl http://127.0.0.1:8080/healthz
go build ./...
go test ./...
```

唯一配置 `ZCLIP_HTTP_ADDR` 默认 `127.0.0.1:8080`。`GET /healthz` 返回 `{"status":"ok"}`，仅表示进程可响应，不表示业务、存储或同步就绪。进程响应 SIGINT/SIGTERM，并在最多 5 秒内优雅关闭 HTTP 服务。不存在配对、信令、WebSocket 或内容 API。

## 模块边界

| 目录 | 职责 |
|---|---|
| `cmd/zclip-server` | 进程入口、信号处理 |
| `internal/app` | 应用装配与生命周期 |
| `internal/config` | 非敏感进程配置 |
| `internal/httpapi` | HTTP 路由；未来接入 HTTP/WebSocket 边界 |
| `internal/auth` | 初始化及设备认证 |
| `internal/membership` | 成员授权校验与撤销传播 |
| `internal/session` | 在线连接与会话 |
| `internal/signaling` | 授权设备之间的 P2P 建连协商 |
| `internal/traversal` | 可选穿透辅助组件接入 |
| `internal/relay` | 在线密文及可验证确认转递 |
| `internal/queue` | 离线密文暂存与投递索引 |
| `internal/storage` | 存储边界；SQLite 元数据及密文内容存储 |
| `internal/maintenance` | 过期清理、容量和必要运行观测 |

业务目录仅有包职责说明，不提供空实现或模拟成功。SQLite 驱动、表结构、信令和投递协议、密码格式及穿透基础设施随详细设计确定。穿透辅助可能是独立组件，不预设在本进程中运行；TURN 等承载内容的辅助路径属于中转，不能标成 P2P 直连。

## Docker 开发入口

```sh
docker compose up --build -d
curl http://127.0.0.1:8080/healthz
docker compose down
```

Compose 默认只绑定本机地址。命名卷挂载到 `/data`，作为后续 SQLite 与密文数据目录的预留，目前不写入内容。此骨架仅提供本机 HTTP 健康检查，公网 HTTPS/WSS、认证和穿透组件尚未接入，不能据此宣称远程同步服务已可用。

所有业务内容通道仅允许端到端密文。服务端不持有设备私钥、内容解密密钥或可自行解密的管理恢复材料，不实现正文检索和预览；日志不记录业务内容或凭据。协议和存储落地时继续遵循 `doc/architecture.md`。

## 测试说明

配置测试通过测试框架临时替换环境变量；路由测试直接使用内存请求与响应记录器；生命周期测试通过仅包含 `Serve`、`Shutdown`、`Close` 的私有边界接入手写假服务。它们不绑定实际端口、不访问数据库。测试覆盖默认配置、无效地址、健康检查、未开放业务路径、服务异常、正常取消及关闭失败后的强制退出。
