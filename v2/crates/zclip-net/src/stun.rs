//! 轻量纯 Rust RFC 5389 STUN 与 `ZCP1` UDP 地址反射探测模块。
//!
//! 功能覆盖：
//! - RFC 5389 STUN Binding Request（20 字节）编码与 Binding Response 解码；
//! - 完整解析 IPv4 / IPv6 `XOR-MAPPED-ADDRESS (0x0020)` 与 `MAPPED-ADDRESS (0x0001)` 回退，
//!   严格校验 Magic Cookie（`0x2112A442`）与 12 字节 Transaction ID；
//! - 轻量 `ZCP1` 地址反射探针（`b"ZCP1\x03" || nonce16`）编解码，对接自建 `zclip-server` UDP 反射端口；
//! - 对比多组探测端点返回的外部映射地址，自动分类 `Open` / `FullCone` / `RestrictedCone` / `Symmetric` / `Unknown`。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::net::UdpSocket;
use zclip_crypto::random_bytes;
use zclip_protocol::relay::NatKind;

use crate::error::{NetError, NetResult};

/// RFC 5389 STUN 固定魔数（`0x2112A442`）。
pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;

/// RFC 5389 STUN 固定头部长度（20 字节）。
pub const STUN_HEADER_LEN: usize = 20;

/// RFC 5389 Binding Request 消息类型。
pub const STUN_MSG_BINDING_REQUEST: u16 = 0x0001;

/// RFC 5389 Binding Success Response 消息类型。
pub const STUN_MSG_BINDING_RESPONSE: u16 = 0x0101;

/// RFC 5389 `MAPPED-ADDRESS` 属性类型（老式回退）。
pub const STUN_ATTR_MAPPED_ADDRESS: u16 = 0x0001;

/// RFC 5389 `XOR-MAPPED-ADDRESS` 属性类型（标准首选）。
pub const STUN_ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// STUN 地址族：IPv4。
const STUN_FAMILY_IPV4: u8 = 0x01;

/// STUN 地址族：IPv6。
const STUN_FAMILY_IPV6: u8 = 0x02;

/// ZClip P2P / 反射 UDP 探针魔数前缀（4 字节）。
pub const ZCP1_MAGIC: &[u8; 4] = b"ZCP1";

/// `ZCP1` 探针类型：打洞探测 Ping。
pub const ZCP1_TYPE_PING: u8 = 0x01;

/// `ZCP1` 探针类型：打洞应答 Pong。
pub const ZCP1_TYPE_PONG: u8 = 0x02;

/// `ZCP1` 探针类型：向自建中转服务端发起的 UDP 地址反射请求。
pub const ZCP1_TYPE_REFLECT_REQ: u8 = 0x03;

/// `ZCP1` 探针类型：自建中转服务端返回的 UDP 地址反射响应。
pub const ZCP1_TYPE_REFLECT_RESP: u8 = 0x04;

/// `ZCP1` 地址反射请求报文长度（`4B magic + 1B type + 16B nonce = 21 字节`）。
pub const ZCP1_REFLECT_REQ_LEN: usize = 21;

/// 单次 STUN / 反射探测默认超时时间。
pub const DEFAULT_STUN_PROBE_TIMEOUT: Duration = Duration::from_millis(1_500);

/// NAT 映射探测结果快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NatProbeResult {
    /// 探测到的本机公网 / 外网映射 UDP 地址（优先取首个成功响应）。
    pub external_addr: Option<SocketAddr>,
    /// 推断的 NAT 映射行为分类。
    pub nat_kind: NatKind,
    /// 成功返回有效外部地址的探测端点数量。
    pub probes_succeeded: usize,
}

/// 判断给定 UDP 报文是否为 RFC 5389 STUN 数据包（首字节 `0x00`/`0x01` 且偏移 `4..8` 为魔数 `0x2112A442`）。
pub fn is_stun_packet(buf: &[u8]) -> bool {
    buf.len() >= STUN_HEADER_LEN
        && (buf[0] == 0x00 || buf[0] == 0x01)
        && buf[4..8] == STUN_MAGIC_COOKIE.to_be_bytes()
}

/// 判断给定 UDP 报文是否为 `ZCP1` 协议包（前缀为 `b"ZCP1"` 且至少含 1 字节类型位）。
pub fn is_zcp1_packet(buf: &[u8]) -> bool {
    buf.len() >= 5 && &buf[..4] == ZCP1_MAGIC
}

/// 编码标准 RFC 5389 STUN Binding Request（固定 20 字节）。
pub fn encode_stun_binding_request(transaction_id: &[u8; 12]) -> [u8; STUN_HEADER_LEN] {
    let mut pkt = [0u8; STUN_HEADER_LEN];
    pkt[0..2].copy_from_slice(&STUN_MSG_BINDING_REQUEST.to_be_bytes());
    // 消息体长度为 0（无额外属性）。
    pkt[2..4].copy_from_slice(&0u16.to_be_bytes());
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt[8..20].copy_from_slice(transaction_id);
    pkt
}

/// 编码标准 RFC 5389 STUN Binding Success Response（携带 `XOR-MAPPED-ADDRESS`，便于服务端或测试回环）。
pub fn encode_stun_binding_response(transaction_id: &[u8; 12], mapped_addr: SocketAddr) -> Vec<u8> {
    let magic_bytes = STUN_MAGIC_COOKIE.to_be_bytes();
    let x_port = mapped_addr.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);

    let mut attr_val = Vec::with_capacity(20);
    attr_val.push(0x00); // 保留字节
    match mapped_addr.ip() {
        IpAddr::V4(v4) => {
            attr_val.push(STUN_FAMILY_IPV4);
            attr_val.extend_from_slice(&x_port.to_be_bytes());
            let ip_bytes = v4.octets();
            for i in 0..4 {
                attr_val.push(ip_bytes[i] ^ magic_bytes[i]);
            }
        }
        IpAddr::V6(v6) => {
            attr_val.push(STUN_FAMILY_IPV6);
            attr_val.extend_from_slice(&x_port.to_be_bytes());
            let mut xor_mask = [0u8; 16];
            xor_mask[0..4].copy_from_slice(&magic_bytes);
            xor_mask[4..16].copy_from_slice(transaction_id);
            let ip_bytes = v6.octets();
            for i in 0..16 {
                attr_val.push(ip_bytes[i] ^ xor_mask[i]);
            }
        }
    }

    let attr_total_len = 4 + attr_val.len();
    let mut out = Vec::with_capacity(STUN_HEADER_LEN + attr_total_len);
    out.extend_from_slice(&STUN_MSG_BINDING_RESPONSE.to_be_bytes());
    out.extend_from_slice(&(attr_total_len as u16).to_be_bytes());
    out.extend_from_slice(&magic_bytes);
    out.extend_from_slice(transaction_id);
    out.extend_from_slice(&STUN_ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    out.extend_from_slice(&(attr_val.len() as u16).to_be_bytes());
    out.extend_from_slice(&attr_val);
    out
}

/// 解码 RFC 5389 STUN Binding Response，严格校验 Magic Cookie 与 12 字节 Transaction ID。
///
/// 优先返回 `XOR-MAPPED-ADDRESS (0x0020)`；若响应仅携带旧属性则自动回退到 `MAPPED-ADDRESS (0x0001)`。
pub fn decode_stun_binding_response(
    buf: &[u8],
    expected_tx_id: &[u8; 12],
) -> NetResult<SocketAddr> {
    if buf.len() < STUN_HEADER_LEN {
        return Err(NetError::Codec("STUN 响应报文短于 20 字节头部".to_string()));
    }

    let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
    if msg_type != STUN_MSG_BINDING_RESPONSE {
        return Err(NetError::Codec(format!(
            "非 STUN Binding Response 类型: 0x{msg_type:04x}"
        )));
    }

    let msg_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    if msg_len % 4 != 0 || STUN_HEADER_LEN + msg_len > buf.len() {
        return Err(NetError::Codec("STUN 响应载荷长度非法或截断".to_string()));
    }

    let cookie = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if cookie != STUN_MAGIC_COOKIE {
        return Err(NetError::SecurityBlocked(
            "stun_magic_cookie_mismatch".to_string(),
        ));
    }

    if &buf[8..20] != expected_tx_id {
        return Err(NetError::SecurityBlocked(
            "stun_transaction_id_mismatch".to_string(),
        ));
    }

    let mut offset = STUN_HEADER_LEN;
    let end = STUN_HEADER_LEN + msg_len;
    let mut fallback_mapped: Option<SocketAddr> = None;

    while offset + 4 <= end {
        let attr_type = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
        let attr_len = u16::from_be_bytes([buf[offset + 2], buf[offset + 3]]) as usize;
        offset += 4;

        if offset + attr_len > end {
            return Err(NetError::Codec("STUN 属性长度越界".to_string()));
        }

        let attr_val = &buf[offset..offset + attr_len];
        match attr_type {
            STUN_ATTR_XOR_MAPPED_ADDRESS => {
                if let Ok(addr) = parse_xor_mapped_address(attr_val, expected_tx_id) {
                    return Ok(addr);
                }
            }
            STUN_ATTR_MAPPED_ADDRESS if fallback_mapped.is_none() => {
                fallback_mapped = parse_mapped_address(attr_val).ok();
            }
            _ => {}
        }

        // RFC 5389 规定每个属性必须按 4 字节边界对齐填充。
        let padded = (attr_len + 3) & !3;
        offset = offset.saturating_add(padded);
    }

    fallback_mapped.ok_or_else(|| {
        NetError::Codec("STUN Binding Response 缺少有效的 XOR-MAPPED/MAPPED-ADDRESS".to_string())
    })
}

/// 解析 `XOR-MAPPED-ADDRESS` 属性值（支持 IPv4 与 IPv6）。
fn parse_xor_mapped_address(val: &[u8], tx_id: &[u8; 12]) -> NetResult<SocketAddr> {
    if val.len() < 4 {
        return Err(NetError::Codec(
            "XOR-MAPPED-ADDRESS 属性长度不足".to_string(),
        ));
    }
    let family = val[1];
    let x_port = u16::from_be_bytes([val[2], val[3]]);
    let port = x_port ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    let magic_bytes = STUN_MAGIC_COOKIE.to_be_bytes();

    match family {
        STUN_FAMILY_IPV4 => {
            if val.len() < 8 {
                return Err(NetError::Codec(
                    "IPv4 XOR-MAPPED-ADDRESS 长度不足 8 字节".to_string(),
                ));
            }
            let ip = Ipv4Addr::new(
                val[4] ^ magic_bytes[0],
                val[5] ^ magic_bytes[1],
                val[6] ^ magic_bytes[2],
                val[7] ^ magic_bytes[3],
            );
            Ok(SocketAddr::new(IpAddr::V4(ip), port))
        }
        STUN_FAMILY_IPV6 => {
            if val.len() < 20 {
                return Err(NetError::Codec(
                    "IPv6 XOR-MAPPED-ADDRESS 长度不足 20 字节".to_string(),
                ));
            }
            let mut mask = [0u8; 16];
            mask[0..4].copy_from_slice(&magic_bytes);
            mask[4..16].copy_from_slice(tx_id);
            let mut octets = [0u8; 16];
            for i in 0..16 {
                octets[i] = val[4 + i] ^ mask[i];
            }
            Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        other => Err(NetError::Codec(format!(
            "不支持的 STUN 地址族: 0x{other:02x}"
        ))),
    }
}

/// 解析老式 `MAPPED-ADDRESS` 回退属性值（支持 IPv4 与 IPv6）。
fn parse_mapped_address(val: &[u8]) -> NetResult<SocketAddr> {
    if val.len() < 4 {
        return Err(NetError::Codec("MAPPED-ADDRESS 属性长度不足".to_string()));
    }
    let family = val[1];
    let port = u16::from_be_bytes([val[2], val[3]]);
    match family {
        STUN_FAMILY_IPV4 => {
            if val.len() < 8 {
                return Err(NetError::Codec(
                    "IPv4 MAPPED-ADDRESS 长度不足 8 字节".to_string(),
                ));
            }
            let ip = Ipv4Addr::new(val[4], val[5], val[6], val[7]);
            Ok(SocketAddr::new(IpAddr::V4(ip), port))
        }
        STUN_FAMILY_IPV6 => {
            if val.len() < 20 {
                return Err(NetError::Codec(
                    "IPv6 MAPPED-ADDRESS 长度不足 20 字节".to_string(),
                ));
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&val[4..20]);
            Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        other => Err(NetError::Codec(format!(
            "不支持的 MAPPED-ADDRESS 地址族: 0x{other:02x}"
        ))),
    }
}

/// 编码轻量 `ZCP1` UDP 地址反射请求报文（`b"ZCP1\x03" || nonce16`，共 21 字节）。
pub fn encode_zcp1_reflect_request(nonce: &[u8; 16]) -> [u8; ZCP1_REFLECT_REQ_LEN] {
    let mut pkt = [0u8; ZCP1_REFLECT_REQ_LEN];
    pkt[0..4].copy_from_slice(ZCP1_MAGIC);
    pkt[4] = ZCP1_TYPE_REFLECT_REQ;
    pkt[5..21].copy_from_slice(nonce);
    pkt
}

/// 编码轻量 `ZCP1` UDP 地址反射响应报文（`b"ZCP1\x04" || nonce16 || family(4/6) || port(u16 BE) || ip`）。
pub fn encode_zcp1_reflect_response(nonce: &[u8; 16], mapped_addr: SocketAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(40);
    out.extend_from_slice(ZCP1_MAGIC);
    out.push(ZCP1_TYPE_REFLECT_RESP);
    out.extend_from_slice(nonce);
    match mapped_addr.ip() {
        IpAddr::V4(v4) => {
            out.push(4);
            out.extend_from_slice(&mapped_addr.port().to_be_bytes());
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(6);
            out.extend_from_slice(&mapped_addr.port().to_be_bytes());
            out.extend_from_slice(&v6.octets());
        }
    }
    out
}

/// 解码轻量 `ZCP1` UDP 地址反射响应，严格校验 16 字节随机 `nonce` 防伪造注入。
///
/// 兼容二进制紧凑格式（`family(4|6) + port(2B) + ip(4B|16B)`）与 UTF-8 `ip:port` 文本格式。
pub fn decode_zcp1_reflect_response(
    buf: &[u8],
    expected_nonce: &[u8; 16],
) -> NetResult<SocketAddr> {
    if buf.len() < ZCP1_REFLECT_REQ_LEN + 1
        || &buf[0..4] != ZCP1_MAGIC
        || buf[4] != ZCP1_TYPE_REFLECT_RESP
    {
        return Err(NetError::Codec("非法的 ZCP1 地址反射响应帧".to_string()));
    }
    if &buf[5..21] != expected_nonce {
        return Err(NetError::SecurityBlocked(
            "zcp1_reflect_nonce_mismatch".to_string(),
        ));
    }

    let payload = &buf[21..];
    // 优先尝试二进制紧凑格式。
    if payload.len() == 7 && payload[0] == 4 {
        let port = u16::from_be_bytes([payload[1], payload[2]]);
        let ip = Ipv4Addr::new(payload[3], payload[4], payload[5], payload[6]);
        return Ok(SocketAddr::new(IpAddr::V4(ip), port));
    }
    if payload.len() == 19 && payload[0] == 6 {
        let port = u16::from_be_bytes([payload[1], payload[2]]);
        let mut octets = [0u8; 16];
        octets.copy_from_slice(&payload[3..19]);
        return Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port));
    }

    // 兼容文本 `ip:port` 编码。
    let text = std::str::from_utf8(payload)
        .map_err(|_| NetError::Codec("无法解析 ZCP1 地址反射响应体".to_string()))?;
    text.trim()
        .parse::<SocketAddr>()
        .map_err(|e| NetError::Codec(format!("ZCP1 反射地址解析失败: {e}")))
}

/// 根据本机绑定地址与多组探测端点返回的外部映射地址列表推断 [`NatKind`]。
pub fn classify_nat(local_addr: Option<SocketAddr>, mapped_addrs: &[SocketAddr]) -> NatKind {
    let Some(&first) = mapped_addrs.first() else {
        return NatKind::Unknown;
    };

    // 若本机绑定了明确的非通配 IP，且所有外部映射地址均与本机地址端口完全一致，则判定为 Open。
    if let Some(local) = local_addr {
        if !local.ip().is_unspecified() && mapped_addrs.iter().all(|&m| m == local) {
            return NatKind::Open;
        }
    }

    if mapped_addrs.len() >= 2 {
        // 对同一本地 UDP 套接字，若不同探测端点观测到不同外网端口或 IP，则为对称 NAT。
        let all_same_port_and_ip = mapped_addrs.iter().all(|&m| m == first);
        if !all_same_port_and_ip {
            return NatKind::Symmetric;
        }
        return NatKind::FullCone;
    }

    // 仅有单个探测端点成功响应时，已获得外部映射但尚不足以证明全锥形，归类为 RestrictedCone 以允许尝试同时打洞。
    NatKind::RestrictedCone
}

/// 在已绑定的 [`UdpSocket`] 上向多个 STUN / `ZCP1` 反射端点发起探测，返回聚合后的 [`NatProbeResult`]。
///
/// 针对每个端点：先发送 RFC 5389 STUN Binding Request；若在半数超时窗口内未收到 STUN 响应，
/// 自动回退发送轻量 `ZCP1\x03` 反射探针以兼容仅开启 `ZCP1` 反射的自建端口。
pub async fn probe_nat_on_socket(
    socket: &UdpSocket,
    stun_addrs: &[SocketAddr],
    per_probe_timeout: Duration,
) -> NatProbeResult {
    let local_addr = socket.local_addr().ok();
    let timeout = if per_probe_timeout.is_zero() {
        DEFAULT_STUN_PROBE_TIMEOUT
    } else {
        per_probe_timeout
    };

    let mut mapped_addrs = Vec::new();
    for &server_addr in stun_addrs {
        if let Some(mapped) = probe_single_endpoint(socket, server_addr, timeout).await {
            mapped_addrs.push(mapped);
        }
    }

    let nat_kind = classify_nat(local_addr, &mapped_addrs);
    NatProbeResult {
        external_addr: mapped_addrs.first().copied(),
        nat_kind,
        probes_succeeded: mapped_addrs.len(),
    }
}

/// 在给定 `UdpSocket` 上向单个探测端点执行 STUN 优先 + `ZCP1` 反射回退探测。
async fn probe_single_endpoint(
    socket: &UdpSocket,
    server_addr: SocketAddr,
    timeout: Duration,
) -> Option<SocketAddr> {
    let tx_id = random_bytes::<12>();
    let stun_req = encode_stun_binding_request(&tx_id);
    let zcp_nonce = random_bytes::<16>();
    let zcp_req = encode_zcp1_reflect_request(&zcp_nonce);

    let _ = socket.send_to(&stun_req, server_addr).await;

    let half_timeout = (timeout / 2).max(Duration::from_millis(100));
    let deadline = tokio::time::Instant::now() + timeout;
    let fallback_at = tokio::time::Instant::now() + half_timeout;
    let mut zcp_sent = false;
    let mut buf = [0u8; 512];

    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return None;
        }
        let next_wait = if !zcp_sent && fallback_at < deadline {
            fallback_at.saturating_duration_since(now)
        } else {
            deadline.saturating_duration_since(now)
        };

        match tokio::time::timeout(next_wait, socket.recv_from(&mut buf)).await {
            Ok(Ok((n, _src))) => {
                let pkt = &buf[..n];
                if is_stun_packet(pkt) {
                    if let Ok(mapped) = decode_stun_binding_response(pkt, &tx_id) {
                        return Some(mapped);
                    }
                } else if is_zcp1_packet(pkt) {
                    if let Ok(mapped) = decode_zcp1_reflect_response(pkt, &zcp_nonce) {
                        return Some(mapped);
                    }
                }
            }
            Ok(Err(_)) => return None,
            Err(_) => {
                if !zcp_sent {
                    zcp_sent = true;
                    let _ = socket.send_to(&zcp_req, server_addr).await;
                } else {
                    return None;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stun_ipv4_and_ipv6_xor_mapped_roundtrip_and_tx_id_check() {
        let tx_id = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 1, 2, 3, 4];
        let req = encode_stun_binding_request(&tx_id);
        assert_eq!(req.len(), 20);
        assert!(is_stun_packet(&req));

        // IPv4 XOR-MAPPED-ADDRESS 往返校验。
        let v4_addr: SocketAddr = "203.0.113.42:54321".parse().unwrap();
        let resp_v4 = encode_stun_binding_response(&tx_id, v4_addr);
        assert!(is_stun_packet(&resp_v4));
        assert_eq!(
            decode_stun_binding_response(&resp_v4, &tx_id).unwrap(),
            v4_addr
        );

        // IPv6 XOR-MAPPED-ADDRESS 往返校验。
        let v6_addr: SocketAddr = "[2001:db8::1234:5678]:49152".parse().unwrap();
        let resp_v6 = encode_stun_binding_response(&tx_id, v6_addr);
        assert_eq!(
            decode_stun_binding_response(&resp_v6, &tx_id).unwrap(),
            v6_addr
        );

        // 篡改 Transaction ID 必须触发安全阻断。
        let wrong_tx = [0xFFu8; 12];
        let err = decode_stun_binding_response(&resp_v4, &wrong_tx).unwrap_err();
        assert!(err.is_security_blocked());
    }

    #[test]
    fn stun_mapped_address_fallback_works() {
        let tx_id = [0xAAu8; 12];
        let mut resp = Vec::new();
        resp.extend_from_slice(&STUN_MSG_BINDING_RESPONSE.to_be_bytes());
        resp.extend_from_slice(&12u16.to_be_bytes()); // 4B attr header + 8B IPv4 MAPPED-ADDRESS
        resp.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        resp.extend_from_slice(&tx_id);
        resp.extend_from_slice(&STUN_ATTR_MAPPED_ADDRESS.to_be_bytes());
        resp.extend_from_slice(&8u16.to_be_bytes());
        resp.extend_from_slice(&[0x00, STUN_FAMILY_IPV4]);
        resp.extend_from_slice(&40000u16.to_be_bytes());
        resp.extend_from_slice(&[198, 51, 100, 7]);

        let decoded = decode_stun_binding_response(&resp, &tx_id).unwrap();
        assert_eq!(decoded, "198.51.100.7:40000".parse::<SocketAddr>().unwrap());
    }

    #[test]
    fn zcp1_reflect_encode_decode_and_nat_classification() {
        let nonce = [0x5Au8; 16];
        let req = encode_zcp1_reflect_request(&nonce);
        assert_eq!(req.len(), 21);
        assert!(is_zcp1_packet(&req));
        assert_eq!(req[4], ZCP1_TYPE_REFLECT_REQ);

        let mapped: SocketAddr = "198.51.100.88:55123".parse().unwrap();
        let resp = encode_zcp1_reflect_response(&nonce, mapped);
        assert_eq!(decode_zcp1_reflect_response(&resp, &nonce).unwrap(), mapped);
        assert!(decode_zcp1_reflect_response(&resp, &[0x00; 16])
            .unwrap_err()
            .is_security_blocked());

        // NAT 分类断言。
        assert_eq!(classify_nat(None, &[]), NatKind::Unknown);
        assert_eq!(classify_nat(Some(mapped), &[mapped, mapped]), NatKind::Open);
        let local: SocketAddr = "192.168.1.20:55123".parse().unwrap();
        assert_eq!(
            classify_nat(Some(local), &[mapped, mapped]),
            NatKind::FullCone
        );
        assert_eq!(
            classify_nat(Some(local), &[mapped]),
            NatKind::RestrictedCone
        );
        let mapped_diff_port: SocketAddr = "198.51.100.88:55999".parse().unwrap();
        assert_eq!(
            classify_nat(Some(local), &[mapped, mapped_diff_port]),
            NatKind::Symmetric
        );
    }
}
