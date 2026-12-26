//! 零外部依赖内置 UDP STUN（RFC 5389）与 ZClip 轻量地址反射服务模块。
//!
//! 用于协助跨网客户端探测公网映射地址（Server-Reflexive Address）与 NAT 类型：
//! - 识别标准 RFC 5389 STUN Binding Request（类型 `0x0001`，魔数 `0x2112A442`，总长 ≥ 20 字节），
//!   返回标准 Binding Success Response（`0x0101`）与 `XOR-MAPPED-ADDRESS`（支持 IPv4 与 IPv6）；
//! - 识别 ZClip 轻量反射探针（`b"ZCP1\x03" || nonce16`，共 21 字节），
//!   回传 `b"ZCP1\x04" || nonce16 || utf8(peer_socket_addr)`；
//! - 内置固定容量按源 IP 分桶限流（单源每秒最多 30 包，总桶数硬封顶 4096），防 UDP 反射放大与内存膨胀；
//! - 严格忽略任何畸形、截断或超长 UDP 报文，绝不 panic，且不分配无界内存。

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::debug;

use crate::state::current_time_ms;

/// RFC 5389 固定魔数（`0x2112A442`）。
pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
/// RFC 5389 固定魔数大端字节数组。
const STUN_MAGIC_COOKIE_BYTES: [u8; 4] = STUN_MAGIC_COOKIE.to_be_bytes();
/// RFC 5389 STUN Binding Request 消息类型。
const STUN_BINDING_REQUEST: [u8; 2] = [0x00, 0x01];
/// RFC 5389 STUN Binding Success Response 消息类型。
const STUN_BINDING_SUCCESS_RESPONSE: [u8; 2] = [0x01, 0x01];
/// RFC 5389 `XOR-MAPPED-ADDRESS` 属性类型（`0x0020`）。
const STUN_ATTR_XOR_MAPPED_ADDRESS: [u8; 2] = [0x00, 0x20];
/// RFC 5389 STUN 固定报文头长度（20 字节）。
const STUN_HEADER_LEN: usize = 20;

/// ZClip 轻量地址反射请求前缀（`ZCP1` + 类型 `0x03`）。
pub const ZCP1_REFLECT_REQ_PREFIX: &[u8; 5] = b"ZCP1\x03";
/// ZClip 轻量地址反射响应前缀（`ZCP1` + 类型 `0x04`）。
pub const ZCP1_REFLECT_RESP_PREFIX: &[u8; 5] = b"ZCP1\x04";
/// ZClip 轻量地址反射请求固定长度（5 字节前缀 + 16 字节随机 nonce）。
pub const ZCP1_REFLECT_REQ_LEN: usize = 21;

/// 允许接收处理的单个 UDP 报文最大字节数（超出则丢弃，避免异常大包占用处理时间）。
const MAX_UDP_PACKET_BYTES: usize = 1280;
/// 复用接收缓冲区大小（比最大允许包长多 1 字节用于识别超长包）。
const RECV_BUF_BYTES: usize = MAX_UDP_PACKET_BYTES + 1;

/// UDP STUN 单源 IP 每秒最大允许应答包数（防 UDP 反射放大滥用）。
pub const MAX_STUN_PACKETS_PER_SEC: u32 = 30;
/// UDP STUN 限流表最大源 IP 桶数（固定容量封顶，杜绝伪造源 IP 撑爆内存）。
const MAX_STUN_RATE_BUCKETS: usize = 4096;
/// 限流统计窗口长度（1 秒，单位毫秒）。
const STUN_RATE_WINDOW_MS: u64 = 1_000;

/// 单个源 IP 在当前 1 秒窗口内的请求计数。
#[derive(Debug, Clone, Copy)]
struct IpRateWindow {
    window_start_ms: u64,
    count: u32,
}

/// 固定容量按源 IP 分桶的轻量 UDP STUN 速率限制器。
struct UdpRateLimiter {
    buckets: HashMap<IpAddr, IpRateWindow>,
    max_buckets: usize,
    max_per_sec: u32,
}

impl UdpRateLimiter {
    /// 创建默认容量（4096 桶，每秒 30 包）的 UDP 限流器。
    fn new() -> Self {
        Self::with_limits(MAX_STUN_RATE_BUCKETS, MAX_STUN_PACKETS_PER_SEC)
    }

    /// 创建指定上限的 UDP 限流器（便于单元测试覆盖边界条件）。
    fn with_limits(max_buckets: usize, max_per_sec: u32) -> Self {
        Self {
            buckets: HashMap::new(),
            max_buckets: max_buckets.max(1),
            max_per_sec: max_per_sec.max(1),
        }
    }

    /// 检查给定源 IP 在 `now_ms` 时刻是否允许应答；超限或桶满时静默丢弃并返回 `false`。
    fn allow(&mut self, ip: IpAddr, now_ms: u64) -> bool {
        if !self.buckets.contains_key(&ip) && self.buckets.len() >= self.max_buckets {
            // 优先回收已过期窗口的桶，防止伪造源 IP 泛洪引发内存无限增长。
            self.buckets
                .retain(|_, w| now_ms.saturating_sub(w.window_start_ms) < STUN_RATE_WINDOW_MS * 2);
            if self.buckets.len() >= self.max_buckets {
                return false;
            }
        }

        let entry = self.buckets.entry(ip).or_insert(IpRateWindow {
            window_start_ms: now_ms,
            count: 0,
        });

        if now_ms.saturating_sub(entry.window_start_ms) >= STUN_RATE_WINDOW_MS {
            entry.window_start_ms = now_ms;
            entry.count = 1;
            return true;
        }

        if entry.count < self.max_per_sec {
            entry.count += 1;
            true
        } else {
            false
        }
    }
}

/// 内置 UDP STUN / 地址反射服务运行句柄。
///
/// 持有实际绑定的本地 UDP 地址、优雅停机通知通道以及后台协程句柄。
/// 即使调用方未显式调用 [`UdpStunHandle::shutdown`]，释放时也会触发停机信号防止泄漏。
pub struct UdpStunHandle {
    /// 实际绑定的本地 UDP 监听地址。
    pub local_addr: SocketAddr,
    /// 优雅停机通知发送端（发送 `true` 通知收发循环退出）。
    pub shutdown_tx: watch::Sender<bool>,
    /// 后台 UDP 收发异步协程句柄。
    pub task: JoinHandle<()>,
}

impl UdpStunHandle {
    /// 绑定指定 UDP 地址并启动内置 STUN / 地址反射后台协程。
    pub async fn spawn(bind_addr: &str) -> std::io::Result<Self> {
        let socket = UdpSocket::bind(bind_addr).await?;
        let local_addr = socket.local_addr()?;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(run_udp_stun_loop(socket, shutdown_rx));
        Ok(Self {
            local_addr,
            shutdown_tx,
            task,
        })
    }

    /// 触发优雅停机并等待后台 UDP 收发协程完全退出。
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
    }
}

/// 驱动内置 UDP STUN / 地址反射主循环，复用固定栈缓冲区与有界限流器实现低内存防放大运行。
async fn run_udp_stun_loop(socket: UdpSocket, mut shutdown_rx: watch::Receiver<bool>) {
    let mut recv_buf = [0u8; RECV_BUF_BYTES];
    let mut limiter = UdpRateLimiter::new();

    loop {
        tokio::select! {
            recv_res = socket.recv_from(&mut recv_buf) => {
                match recv_res {
                    Ok((len, peer)) => {
                        // 超长或空包直接静默忽略，绝不 panic。
                        if len == 0 || len > MAX_UDP_PACKET_BYTES {
                            continue;
                        }
                        if !limiter.allow(peer.ip(), current_time_ms()) {
                            continue;
                        }
                        if let Some(reply) = build_udp_response(&recv_buf[..len], peer) {
                            // 单个 UDP 回包发送失败不影响其他客户端探测。
                            if let Err(err) = socket.send_to(&reply, peer).await {
                                debug!("UDP STUN 回包发送失败: {err}");
                            }
                        }
                    }
                    Err(err) => {
                        // Windows 收到 ICMP 端口不可达或超长包时会返回 ConnectionReset/MessageTooLong，
                        // 此类瞬时错误不能中断整个 UDP 服务循环。
                        debug!("UDP STUN 接收报文发生可忽略错误: {err}");
                    }
                }
            }
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
        }
    }
}

/// 解析单个入站 UDP 报文并构造对应响应；无法识别或畸形报文返回 `None`。
pub fn build_udp_response(packet: &[u8], peer: SocketAddr) -> Option<Vec<u8>> {
    if packet.len() > MAX_UDP_PACKET_BYTES {
        return None;
    }

    // 1. 优先匹配 ZClip 轻量地址反射探针（21 字节固定长度）。
    if packet.len() == ZCP1_REFLECT_REQ_LEN && &packet[..5] == ZCP1_REFLECT_REQ_PREFIX {
        return Some(encode_zcp1_reflect_response(&packet[5..21], peer));
    }

    // 2. 匹配标准 RFC 5389 STUN Binding Request（总长 ≥ 20 字节）。
    if packet.len() >= STUN_HEADER_LEN
        && packet[0..2] == STUN_BINDING_REQUEST
        && packet[4..8] == STUN_MAGIC_COOKIE_BYTES
    {
        let declared_attr_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
        // RFC 5389 规定属性长度必须为 4 字节对齐且不得超出实际收包长度。
        if (declared_attr_len & 0x03) != 0 || STUN_HEADER_LEN + declared_attr_len > packet.len() {
            return None;
        }
        let mut tx_id = [0u8; 12];
        tx_id.copy_from_slice(&packet[8..20]);
        return Some(encode_stun_binding_response(&tx_id, peer));
    }

    None
}

/// 编码标准 RFC 5389 STUN Binding Success Response（含 `XOR-MAPPED-ADDRESS` 属性，支持 IPv4 与 IPv6）。
pub fn encode_stun_binding_response(transaction_id: &[u8; 12], peer: SocketAddr) -> Vec<u8> {
    let x_port = peer.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);

    match peer {
        SocketAddr::V4(v4) => {
            // 属性值 8 字节（1B 保留 + 1B 协议族 + 2B X-Port + 4B X-Address），含 4B 属性头共 12 字节。
            let attr_value_len: u16 = 8;
            let msg_len: u16 = 4 + attr_value_len;
            let mut out = Vec::with_capacity(STUN_HEADER_LEN + msg_len as usize);

            out.extend_from_slice(&STUN_BINDING_SUCCESS_RESPONSE);
            out.extend_from_slice(&msg_len.to_be_bytes());
            out.extend_from_slice(&STUN_MAGIC_COOKIE_BYTES);
            out.extend_from_slice(transaction_id);

            out.extend_from_slice(&STUN_ATTR_XOR_MAPPED_ADDRESS);
            out.extend_from_slice(&attr_value_len.to_be_bytes());
            out.push(0x00); // 保留字节
            out.push(0x01); // IPv4 地址族
            out.extend_from_slice(&x_port.to_be_bytes());

            let ip_octets = v4.ip().octets();
            for i in 0..4 {
                out.push(ip_octets[i] ^ STUN_MAGIC_COOKIE_BYTES[i]);
            }
            out
        }
        SocketAddr::V6(v6) => {
            // 属性值 20 字节（1B 保留 + 1B 协议族 + 2B X-Port + 16B X-Address），含 4B 属性头共 24 字节。
            let attr_value_len: u16 = 20;
            let msg_len: u16 = 4 + attr_value_len;
            let mut out = Vec::with_capacity(STUN_HEADER_LEN + msg_len as usize);

            out.extend_from_slice(&STUN_BINDING_SUCCESS_RESPONSE);
            out.extend_from_slice(&msg_len.to_be_bytes());
            out.extend_from_slice(&STUN_MAGIC_COOKIE_BYTES);
            out.extend_from_slice(transaction_id);

            out.extend_from_slice(&STUN_ATTR_XOR_MAPPED_ADDRESS);
            out.extend_from_slice(&attr_value_len.to_be_bytes());
            out.push(0x00); // 保留字节
            out.push(0x02); // IPv6 地址族
            out.extend_from_slice(&x_port.to_be_bytes());

            // RFC 5389 §15.2：IPv6 地址按字节与 (Magic Cookie || Transaction ID) 异或。
            let ip_octets = v6.ip().octets();
            let mut mask = [0u8; 16];
            mask[..4].copy_from_slice(&STUN_MAGIC_COOKIE_BYTES);
            mask[4..16].copy_from_slice(transaction_id);
            for i in 0..16 {
                out.push(ip_octets[i] ^ mask[i]);
            }
            out
        }
    }
}

/// 编码 ZClip 轻量反射响应：`b"ZCP1\x04" || nonce16 || utf8(peer_socket_addr)`。
fn encode_zcp1_reflect_response(nonce: &[u8], peer: SocketAddr) -> Vec<u8> {
    let addr_text = peer.to_string();
    let mut out = Vec::with_capacity(5 + 16 + addr_text.len());
    out.extend_from_slice(ZCP1_REFLECT_RESP_PREFIX);
    out.extend_from_slice(nonce);
    out.extend_from_slice(addr_text.as_bytes());
    out
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::*;

    /// 构造标准 20 字节 RFC 5389 STUN Binding Request 报文。
    fn make_stun_request(tx_id: [u8; 12]) -> Vec<u8> {
        let mut req = Vec::with_capacity(20);
        req.extend_from_slice(&STUN_BINDING_REQUEST);
        req.extend_from_slice(&0u16.to_be_bytes());
        req.extend_from_slice(&STUN_MAGIC_COOKIE_BYTES);
        req.extend_from_slice(&tx_id);
        req
    }

    #[test]
    fn stun_binding_response_decodes_ipv4_and_ipv6_correctly() {
        let tx_id = [
            0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xA9, 0xBA, 0xCB,
        ];
        let req = make_stun_request(tx_id);

        // IPv4 校验。
        let v4_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)), 54321);
        let resp_v4 = build_udp_response(&req, v4_peer).expect("应返回 IPv4 STUN 响应");
        assert_eq!(resp_v4.len(), 32);
        assert_eq!(&resp_v4[0..2], &STUN_BINDING_SUCCESS_RESPONSE);
        assert_eq!(u16::from_be_bytes([resp_v4[2], resp_v4[3]]), 12);
        assert_eq!(&resp_v4[4..8], &STUN_MAGIC_COOKIE_BYTES);
        assert_eq!(&resp_v4[8..20], &tx_id);
        assert_eq!(&resp_v4[20..22], &STUN_ATTR_XOR_MAPPED_ADDRESS);
        assert_eq!(u16::from_be_bytes([resp_v4[22], resp_v4[23]]), 8);
        assert_eq!(resp_v4[25], 0x01);
        let decoded_port =
            u16::from_be_bytes([resp_v4[26], resp_v4[27]]) ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
        assert_eq!(decoded_port, 54321);
        let decoded_ip = Ipv4Addr::new(
            resp_v4[28] ^ STUN_MAGIC_COOKIE_BYTES[0],
            resp_v4[29] ^ STUN_MAGIC_COOKIE_BYTES[1],
            resp_v4[30] ^ STUN_MAGIC_COOKIE_BYTES[2],
            resp_v4[31] ^ STUN_MAGIC_COOKIE_BYTES[3],
        );
        assert_eq!(decoded_ip, Ipv4Addr::new(203, 0, 113, 42));

        // IPv6 校验。
        let v6_ip = Ipv6Addr::new(
            0x2001, 0x0db8, 0x85a3, 0x0000, 0x0000, 0x8a2e, 0x0370, 0x7334,
        );
        let v6_peer = SocketAddr::new(IpAddr::V6(v6_ip), 61234);
        let resp_v6 = build_udp_response(&req, v6_peer).expect("应返回 IPv6 STUN 响应");
        assert_eq!(resp_v6.len(), 44);
        assert_eq!(u16::from_be_bytes([resp_v6[2], resp_v6[3]]), 24);
        assert_eq!(resp_v6[25], 0x02);
        let decoded_port_v6 =
            u16::from_be_bytes([resp_v6[26], resp_v6[27]]) ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
        assert_eq!(decoded_port_v6, 61234);
        let mut mask = [0u8; 16];
        mask[..4].copy_from_slice(&STUN_MAGIC_COOKIE_BYTES);
        mask[4..16].copy_from_slice(&tx_id);
        let mut octets = [0u8; 16];
        for i in 0..16 {
            octets[i] = resp_v6[28 + i] ^ mask[i];
        }
        assert_eq!(Ipv6Addr::from(octets), v6_ip);
    }

    #[test]
    fn zcp1_reflect_and_malformed_packets_handled_safely() {
        let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)), 43210);
        let nonce = [0xABu8; 16];
        let mut probe = Vec::with_capacity(ZCP1_REFLECT_REQ_LEN);
        probe.extend_from_slice(ZCP1_REFLECT_REQ_PREFIX);
        probe.extend_from_slice(&nonce);

        let resp = build_udp_response(&probe, peer).expect("应返回 ZCP1 反射响应");
        assert_eq!(&resp[..5], ZCP1_REFLECT_RESP_PREFIX);
        assert_eq!(&resp[5..21], &nonce);
        assert_eq!(
            std::str::from_utf8(&resp[21..]).unwrap(),
            "198.51.100.7:43210"
        );

        // 畸形短包、错魔数、截断属性长度、超长包均必须静默返回 None，绝不 panic。
        assert!(build_udp_response(&[], peer).is_none());
        assert!(build_udp_response(b"ZCP1\x03short", peer).is_none());
        assert!(build_udp_response(&[0x00; 20], peer).is_none());
        let mut truncated_attr = make_stun_request([1u8; 12]);
        truncated_attr[2..4].copy_from_slice(&16u16.to_be_bytes());
        assert!(build_udp_response(&truncated_attr, peer).is_none());
        assert!(build_udp_response(&vec![0xFFu8; MAX_UDP_PACKET_BYTES + 10], peer).is_none());
    }

    #[test]
    fn udp_rate_limiter_enforces_per_ip_rate_and_bucket_cap() {
        let mut limiter = UdpRateLimiter::with_limits(2, 30);
        let ip1 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2));
        let ip3 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 3));

        // 同一秒内允许 30 包，第 31 包被丢弃。
        for _ in 0..30 {
            assert!(limiter.allow(ip1, 10_000));
        }
        assert!(!limiter.allow(ip1, 10_500));

        // 第二个源 IP 不受影响，且此时桶数达到上限 2，第三个新源 IP 在桶未过期前被拒绝（不涨内存）。
        assert!(limiter.allow(ip2, 10_500));
        assert!(!limiter.allow(ip3, 10_500));
        assert_eq!(limiter.buckets.len(), 2);

        // 跨过 1 秒窗口后 ip1 自动恢复；跨过 2 秒过期清理后 ip3 可接纳。
        assert!(limiter.allow(ip1, 11_000));
        assert!(limiter.allow(ip3, 14_000));
    }
}
