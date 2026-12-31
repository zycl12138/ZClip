//! ZClip v2 轻量中转服务端可执行入口。
//!
//! - 支持本地离线管理子命令 `zclip-server admin ...`（零公网管理面，直接操作 `ZCLIP_SERVER_DATA_DIR`）；
//! - 无参数运行时初始化脱敏日志、加载 `ZCLIP_SERVER_*` 环境变量配置、打印服务端公钥短指纹与鉴权模式、
//!   启动后台定期清理任务、托管 `axum::serve` HTTP/WebSocket 服务并支持 `Ctrl+C` / `SIGTERM` 优雅停机。

use std::env;
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;

use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;
use zclip_server::{build_router, spawn_cleanup_task, ServerConfig, ServerState, UdpStunHandle};

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if let Some(first) = args.first() {
        if first == "admin" {
            return match zclip_server::admin::run_admin_cli(&args[1..]) {
                Ok(output) => {
                    print!("{output}");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("管理命令执行失败: {err}");
                    ExitCode::FAILURE
                }
            };
        }
    }

    init_tracing();

    let config = match ServerConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            error!("服务端配置加载失败: {err}");
            return ExitCode::FAILURE;
        }
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let bind_addr = config.bind_addr.clone();
    let state = match ServerState::new_with_shutdown(config, shutdown_tx.clone()) {
        Ok(state) => Arc::new(state),
        Err(err) => {
            error!("服务端状态与存储初始化失败: {err}");
            return ExitCode::FAILURE;
        }
    };

    let listener = match TcpListener::bind(&bind_addr).await {
        Ok(listener) => listener,
        Err(err) => {
            error!("监听地址 {bind_addr} 绑定失败: {err}");
            return ExitCode::FAILURE;
        }
    };

    let actual_addr = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or(bind_addr);

    // 按配置启动内置 UDP STUN / 地址反射服务（与 HTTP 同端口 UDP 或独立端口）。
    let stun_handle = match state.config.udp_stun_bind_addr.clone() {
        Some(udp_bind) => match UdpStunHandle::spawn(&udp_bind).await {
            Ok(handle) => {
                state.set_udp_stun_addr(Some(handle.local_addr.to_string()));
                info!(
                    udp_stun_addr = %handle.local_addr,
                    advertised_stun_addr = ?state.udp_stun_addr(),
                    "内置 UDP STUN / 地址反射服务已启动"
                );
                Some(handle)
            }
            Err(err) => {
                state.set_udp_stun_addr(None);
                warn!("内置 UDP STUN 监听 {udp_bind} 绑定失败，已降级关闭 UDP STUN: {err}");
                None
            }
        },
        None => {
            state.set_udp_stun_addr(None);
            info!("内置 UDP STUN / 地址反射服务已按配置关闭");
            None
        }
    };

    // 启动摘要仅输出脱敏运行参数与公钥指纹，严禁输出密码或反代密钥。
    info!(
        addr = %actual_addr,
        server_pubkey_fingerprint = %state.server_identity().short_fingerprint(),
        auth_mode = state.config.auth_mode.as_str(),
        trusted_proxy_cidrs = state.config.trusted_proxies.len(),
        proxy_secret_enabled = state.config.proxy_secret.is_some(),
        allowed_groups_count = state.config.allowed_groups.as_ref().map_or(0, Vec::len),
        udp_stun_addr = ?state.udp_stun_addr(),
        data_dir = ?state.config.data_dir,
        max_groups = state.config.max_groups,
        max_staged_events_per_group = state.config.max_staged_events_per_group,
        max_relay_file_bytes = state.config.max_relay_file_bytes,
        "zclip-server 已启动（公网零信任密文中转模式）"
    );

    let cleanup_handle = spawn_cleanup_task(Arc::clone(&state), shutdown_rx);

    let router = build_router(state);
    let shutdown_tx_for_signal = shutdown_tx.clone();
    let serve_result = axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        shutdown_signal().await;
        // 停机信号到达瞬间立刻广播给所有 WebSocket 连接与后台任务，避免优雅停机被长连接阻塞。
        let _ = shutdown_tx_for_signal.send(true);
    })
    .await;

    let _ = shutdown_tx.send(true);
    let _ = cleanup_handle.await;
    if let Some(handle) = stun_handle {
        handle.shutdown().await;
    }

    match serve_result {
        Ok(()) => {
            info!("zclip-server 已优雅退出");
            ExitCode::SUCCESS
        }
        Err(err) => {
            error!("服务运行异常退出: {err}");
            ExitCode::FAILURE
        }
    }
}

/// 初始化结构化日志订阅器（默认 `info`，支持通过 `RUST_LOG` 覆写）。
fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .compact()
        .init();
}

/// 监听 `Ctrl+C` 与 Unix `SIGTERM` 信号，触发优雅停机。
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                let _ = sigterm.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {
            info!("收到 Ctrl+C 信号，开始优雅停机");
        }
        _ = terminate => {
            info!("收到 SIGTERM 信号，开始优雅停机");
        }
    }
}
