# syntax=docker/dockerfile:1
# ZClip v2 轻量密文中转与短期暂存服务端多阶段构建文件
# 构建上下文为仓库内的 v2/ 目录，例如：
#   docker build -f server/Dockerfile -t zclip-server:latest .

FROM rust:1-slim-bookworm AS builder

WORKDIR /workspace

# 安装编译 bundled SQLite 所需的轻量 C 工具链
RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc libc6-dev pkg-config \
    && rm -rf /var/lib/apt/lists/*

# 复制工作区清单、锁文件与源码（v2/.dockerignore 已排除 target、node_modules、dist、mobile 等无关目录）
# 注意：仅构建 -p zclip-server 时 Cargo 不会编译 zclip-desktop 或执行其 build.rs，无需 GTK/前端产物
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY server ./server
COPY apps ./apps

# 构建发布版单二进制并剥离调试符号以压小镜像体积
RUN cargo build --release --locked -p zclip-server \
    && strip /workspace/target/release/zclip-server

FROM debian:bookworm-slim AS runtime

# 仅保留根证书与健康检查所需 curl，以非 root 用户 zclip(10001) 运行，杜绝多余运行时组件
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 zclip \
    && useradd --uid 10001 --gid zclip --home-dir /data --shell /usr/sbin/nologin zclip \
    && mkdir -p /data/blobs \
    && chown -R zclip:zclip /data

COPY --from=builder /workspace/target/release/zclip-server /usr/local/bin/zclip-server

USER zclip
WORKDIR /data

ENV ZCLIP_SERVER_BIND_ADDR=0.0.0.0:8787 \
    ZCLIP_SERVER_DATA_DIR=/data \
    RUST_LOG=info

EXPOSE 8787
EXPOSE 8787/udp

VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8787/healthz || exit 1

ENTRYPOINT ["/usr/local/bin/zclip-server"]
