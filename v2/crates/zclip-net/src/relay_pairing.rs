//! 跨网端到端加密双签配对模块（`zclip-relay://`）。
//!
//! 安全架构与信任边界：
//! - 远程中转服务端仅提供有限时长的引导信箱（`/v1/pairing/session` 与 `/v1/pairing/exchange`），
//!   **绝不审批成员、绝不持有组密钥、绝不获知成员明文名称或组记录**；
//! - 邀请方在客户端本地生成独立 32 字节带外随机密钥 `e2ee_key` 并仅随 [`RelayInviteCode`]
//!   经带外通道（二维码/口令复制）传递给被邀请方，**绝不发送给中转服务器**；
//! - 邀请方与被邀请方基于 `e2ee_key || pairing_id || pairing_secret` 派生一次性 XChaCha20-Poly1305 通道密钥，
//!   所有经中转交换的 [`PairingMessage`]（`Hello` / `Confirm` / `Accepted` / `Rejected`）
//!   均使用 XChaCha20-Poly1305 + 绑定 `(pairing_id, inviter_device_id)` 的 AAD 端到端加密，
//!   确保恶意中转服务器既无法解密配对消息也无法伪造 `Confirm` 注入设备；
//! - 严格复用 [`crate::pairing`] 的 6 位核对码、可选人工 SAS 确认回调与双签 `MembershipAdd` 校验，
//!   并将邀请方 `inviter_device_id` 锚定在 [`RelayInviteCode`] 中防止中转服务端掉包身份。

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64_URL;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};
use zclip_crypto::auth::{format_server_pubkey_short_fingerprint, parse_server_pubkey_hex};
use zclip_crypto::e2ee::LocalStorageCipher;
use zclip_crypto::identity::DeviceKeyMaterial;
use zclip_crypto::{random_bytes, sha256};
use zclip_protocol::membership::{MemberInfo, MembershipAdd, MembershipRecord};
use zclip_protocol::relay::PairingRelayItem;
use zclip_protocol::types::{DeviceId, Digest32, GroupId, MembershipId, PROTOCOL_VERSION};

use crate::error::{NetError, NetResult};
use crate::lan::current_unix_ms;
use crate::pairing::{
    build_pairing_confirm_prompt, create_pairing_hello, invitee_prepare_confirm,
    invitee_verify_accepted, inviter_finalize_membership_add, inviter_verify_confirm_code,
    PairingMessage, PairingSasConfirmCallback,
};
use crate::relay_client::{RelayClient, RelayClientConfig};

/// 跨网配对邀请码字符串前缀。
pub const RELAY_INVITE_PREFIX: &str = "zclip-relay://";

/// 跨网配对引导会话默认有效期（5 分钟，单位毫秒）。
pub const DEFAULT_RELAY_PAIRING_TTL_MS: u64 = 5 * 60 * 1000;

/// 跨网配对轮询中转信箱的默认间隔。
pub const DEFAULT_RELAY_PAIRING_POLL_INTERVAL: Duration = Duration::from_millis(300);

/// 跨网配对轮询遇到瞬时网络错误时的最大连续重试次数。
const MAX_TRANSIENT_POLL_RETRIES: u32 = 8;

/// 跨网配对瞬时网络错误退避等待上限。
const MAX_TRANSIENT_RETRY_BACKOFF: Duration = Duration::from_secs(2);

/// `Option<[u8; 32]>` 的 CBOR 字节串序列化辅助模块，兼容缺失该字段的历史邀请码。
mod opt_bytes_32 {
    use serde::{Deserializer, Serializer};
    use serde_bytes::{ByteBuf, Bytes};

    /// 将 `Option<[u8; 32]>` 序列化为紧凑 CBOR 字节串或 `null`。
    pub fn serialize<S>(val: &Option<[u8; 32]>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match val {
            Some(bytes) => serializer.serialize_some(Bytes::new(bytes)),
            None => serializer.serialize_none(),
        }
    }

    /// 将 CBOR 字节串或 `null` 反序列化为 `Option<[u8; 32]>`。
    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<[u8; 32]>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt: Option<ByteBuf> = serde::Deserialize::deserialize(deserializer)?;
        match opt {
            None => Ok(None),
            Some(buf) => {
                let arr: [u8; 32] = buf.into_vec().try_into().map_err(|v: Vec<u8>| {
                    serde::de::Error::invalid_length(v.len(), &"32 字节服务端 Ed25519 公钥")
                })?;
                Ok(Some(arr))
            }
        }
    }
}

/// 跨网配对邀请码结构（序列化为紧凑可复制的 `zclip-relay://<base64url>`）。
///
/// `Debug` 实现严格脱敏 `pairing_secret` 与 `e2ee_key`，严禁在日志中暴露配对秘密。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayInviteCode {
    /// 协议版本（必须为 `zclip/v2`）。
    pub protocol: String,
    /// 自建远程中转服务端基础地址。
    pub relay_url: String,
    /// 中转服务端签发的跨网配对引导会话 ID（16 字节）。
    #[serde(with = "serde_bytes")]
    pub pairing_id: [u8; 16],
    /// 中转服务端引导信箱访问口令（16 字节，仅用于服务端信箱准入鉴权）。
    #[serde(with = "serde_bytes")]
    pub pairing_secret: [u8; 16],
    /// 客户端本地生成的 32 字节带外端到端加密密钥（绝不发送给中转服务器）。
    #[serde(with = "serde_bytes")]
    pub e2ee_key: [u8; 32],
    /// 邀请方设备标识（被邀请方强绑定校验，杜绝中转服务端掉包邀请方身份）。
    pub inviter_device_id: DeviceId,
    /// 6 位展示核对短码。
    pub short_code: String,
    /// 邀请过期时间戳（Unix 毫秒）。
    pub expires_at_ms: u64,
    /// 可选的中转服务端长期 Ed25519 身份公钥（带外传递，防止新设备首次接入遭假冒中转劫持）。
    #[serde(default, with = "opt_bytes_32")]
    pub server_identity_pub: Option<[u8; 32]>,
}

impl fmt::Debug for RelayInviteCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let server_fp = self
            .server_identity_pub
            .as_ref()
            .map(format_server_pubkey_short_fingerprint);
        f.debug_struct("RelayInviteCode")
            .field("protocol", &self.protocol)
            .field("relay_url", &self.relay_url)
            .field("pairing_id", &hex::encode(self.pairing_id))
            .field("pairing_secret", &"[REDACTED]")
            .field("e2ee_key", &"[REDACTED]")
            .field("inviter_device_id", &self.inviter_device_id)
            .field("short_code", &self.short_code)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("server_identity_fingerprint", &server_fp)
            .finish()
    }
}

impl RelayInviteCode {
    /// 为被邀请方构造无需实例密码的 `PairingGrant` 中转客户端配置，自动钉扎邀请码中的服务端公钥。
    pub fn to_invitee_relay_config(
        &self,
        device_label: Option<String>,
        request_timeout_ms: u64,
    ) -> RelayClientConfig {
        RelayClientConfig {
            base_url: self.relay_url.clone(),
            instance_password: String::new(),
            request_timeout_ms,
            expected_server_pubkey: self.server_identity_pub,
            device_label,
            pairing_grant: Some((self.pairing_id, self.pairing_secret)),
        }
    }

    /// 将跨网配对邀请码编码为紧凑可复制的 `zclip-relay://...` 字符串。
    pub fn encode_string(&self) -> NetResult<String> {
        let mut buf = Vec::new();
        ciborium::into_writer(self, &mut buf)
            .map_err(|e| NetError::Codec(format!("编码跨网配对邀请码失败: {e}")))?;
        Ok(format!("{RELAY_INVITE_PREFIX}{}", BASE64_URL.encode(buf)))
    }

    /// 解析并基础校验 `zclip-relay://...` 跨网配对邀请码字符串。
    pub fn decode_string(raw: &str) -> NetResult<Self> {
        let trimmed = raw.trim();
        let encoded = trimmed.strip_prefix(RELAY_INVITE_PREFIX).ok_or_else(|| {
            NetError::Pairing("跨网邀请码格式错误，必须以 zclip-relay:// 开头".to_string())
        })?;
        let bytes = BASE64_URL
            .decode(encoded)
            .map_err(|e| NetError::Pairing(format!("跨网邀请码 Base64 解码失败: {e}")))?;
        let code: Self = ciborium::from_reader(bytes.as_slice())
            .map_err(|e| NetError::Pairing(format!("跨网邀请码 CBOR 解析失败: {e}")))?;
        if code.protocol != PROTOCOL_VERSION {
            return Err(NetError::SecurityBlocked(format!(
                "跨网邀请码协议版本不兼容: {}",
                code.protocol
            )));
        }
        if code.relay_url.trim().is_empty() || code.short_code.len() != 6 {
            return Err(NetError::Pairing(
                "跨网邀请码缺少有效中转地址或 6 位短码".to_string(),
            ));
        }
        if code.e2ee_key == [0u8; 32] {
            return Err(NetError::SecurityBlocked(
                "跨网邀请码缺少有效的带外 e2ee_key".to_string(),
            ));
        }
        if let Some(server_pub) = code.server_identity_pub {
            validate_server_identity_pubkey(&server_pub)?;
        }
        Ok(code)
    }
}

/// 校验邀请码内携带的服务端 Ed25519 公钥非全零且为合法曲线点。
fn validate_server_identity_pubkey(pubkey: &[u8; 32]) -> NetResult<()> {
    if *pubkey == [0u8; 32] {
        return Err(NetError::SecurityBlocked(
            "跨网邀请码携带非法全零服务端公钥".to_string(),
        ));
    }
    parse_server_pubkey_hex(&hex::encode(pubkey))
        .map_err(|e| NetError::SecurityBlocked(format!("跨网邀请码服务端公钥非法: {e}")))?;
    Ok(())
}

/// 邀请方完成跨网双签后的持久化回调：由调用方原子落盘成员记录并返回最新完整组记录列表。
pub type RelayPairingAcceptCallback = Arc<
    dyn Fn(MembershipRecord, MemberInfo) -> Result<Vec<MembershipRecord>, String> + Send + Sync,
>;

/// 邀请方跨网配对成功后的返回摘要。
#[derive(Debug, Clone)]
pub struct RelayPairingInviterOutcome {
    /// 新加入的同步组成员信息。
    pub added_member: MemberInfo,
    /// 双签生成的 `MembershipAdd` 记录。
    pub add_record: MembershipAdd,
    /// 双方独立派生确认的 6 位核对码。
    pub verification_code: String,
}

/// 被邀请方通过跨网配对完成双签入组后的返回结果。
#[derive(Debug, Clone)]
pub struct RelayPairingCompleted {
    /// 新分配的本机入组标识。
    pub assigned_membership_id: MembershipId,
    /// 邀请方入组标识。
    pub inviter_membership_id: MembershipId,
    /// 当前同步组完整已签名成员记录（供本机调用 `join_group_with_records`）。
    pub group_records: Vec<MembershipRecord>,
    /// 双方独立派生确认的 6 位核对码。
    pub verification_code: String,
}

/// 邀请方向自建中转申请跨网配对引导会话，并在客户端本地生成独立带外 `e2ee_key` 组装 [`RelayInviteCode`]。
pub async fn open_relay_pairing_invite(
    client: &RelayClient,
    group_id: GroupId,
    inviter_mid: MembershipId,
    inviter_keys: &DeviceKeyMaterial,
    ttl_ms: u64,
) -> NetResult<RelayInviteCode> {
    let clamped_ttl = ttl_ms.clamp(10_000, 10 * 60 * 1000);
    let resp = client
        .create_pairing_session(group_id, inviter_mid, clamped_ttl)
        .await?;
    // 自动附带已验签的服务端长期公钥，供被邀请方带外钉扎防假冒中转。
    let server_pubkey = match client.pinned_server_pubkey() {
        Some(pk) => pk,
        None => client.ensure_session().await?.server_pubkey,
    };
    // 客户端独立生成 32 字节带外加密密钥，绝不发送给中转服务器。
    let e2ee_key = random_bytes::<32>();
    Ok(RelayInviteCode {
        protocol: PROTOCOL_VERSION.to_string(),
        relay_url: client.config().base_url.clone(),
        pairing_id: resp.pairing_id,
        pairing_secret: resp.pairing_secret,
        e2ee_key,
        inviter_device_id: DeviceId(inviter_keys.device_id()),
        short_code: resp.short_code,
        expires_at_ms: resp.expires_at_ms,
        server_identity_pub: Some(server_pubkey),
    })
}

/// 邀请方执行端到端加密跨网双签配对全流程（兼容入口，不挂人工 SAS 确认回调）。
#[allow(clippy::too_many_arguments)]
pub async fn inviter_run_relay_pairing(
    client: &RelayClient,
    invite: &RelayInviteCode,
    group_id: GroupId,
    inviter_mid: MembershipId,
    inviter_keys: &DeviceKeyMaterial,
    inviter_display_name: impl Into<String>,
    deps: Vec<Digest32>,
    on_accepted: RelayPairingAcceptCallback,
    poll_interval: Duration,
    timeout: Duration,
) -> NetResult<RelayPairingInviterOutcome> {
    inviter_run_relay_pairing_with_confirm(
        client,
        invite,
        group_id,
        inviter_mid,
        inviter_keys,
        inviter_display_name,
        deps,
        None,
        on_accepted,
        poll_interval,
        timeout,
    )
    .await
}

/// 邀请方执行端到端加密跨网双签配对全流程（支持 6 位 SAS 核对码人工确认回调）。
///
/// 流程：发送加密 `Hello` -> 轮询等待 `Confirm` -> 验签计算 6 位 SAS 核对码 ->
/// 若提供 `on_confirm` 则等待用户确认（拒绝时发送加密 `Rejected` 并返回错误）->
/// 补签并落盘发送加密 `Accepted`。
#[allow(clippy::too_many_arguments)]
pub async fn inviter_run_relay_pairing_with_confirm(
    client: &RelayClient,
    invite: &RelayInviteCode,
    group_id: GroupId,
    inviter_mid: MembershipId,
    inviter_keys: &DeviceKeyMaterial,
    inviter_display_name: impl Into<String>,
    deps: Vec<Digest32>,
    on_confirm: Option<PairingSasConfirmCallback>,
    on_accepted: RelayPairingAcceptCallback,
    poll_interval: Duration,
    timeout: Duration,
) -> NetResult<RelayPairingInviterOutcome> {
    if invite.protocol != PROTOCOL_VERSION {
        return Err(NetError::SecurityBlocked(
            "relay_invite_protocol_incompatible".to_string(),
        ));
    }
    if invite.e2ee_key == [0u8; 32] {
        return Err(NetError::SecurityBlocked(
            "relay_invite_missing_e2ee_key".to_string(),
        ));
    }
    let self_device_id = DeviceId(inviter_keys.device_id());
    if self_device_id != invite.inviter_device_id {
        return Err(NetError::SecurityBlocked(
            "relay_invite_inviter_mismatch".to_string(),
        ));
    }

    let cipher = derive_pairing_channel_cipher(
        &invite.e2ee_key,
        &invite.pairing_id,
        &invite.pairing_secret,
    )?;
    let aad = build_pairing_aad(&invite.pairing_id, &invite.inviter_device_id);

    // 1. 构造并端到端加密发送 Hello 载荷。
    let hello = create_pairing_hello(
        group_id,
        inviter_mid,
        inviter_keys,
        inviter_display_name,
        deps,
    )?;
    let hello_ct = seal_pairing_message(&cipher, &aad, &hello)?;
    let mut after_seq = 0u64;
    let initial_items = client
        .exchange_pairing(
            invite.pairing_id,
            invite.pairing_secret,
            Some(hello_ct),
            after_seq,
        )
        .await?;
    for item in &initial_items {
        after_seq = after_seq.max(item.seq);
    }

    // 2. 轮询等待被邀请方的端到端加密 Confirm 消息（对瞬时网络抖动做有限退避重试，坏包安全跳过）。
    let deadline = tokio::time::Instant::now() + timeout;
    let sleep_step = if poll_interval.is_zero() {
        DEFAULT_RELAY_PAIRING_POLL_INTERVAL
    } else {
        poll_interval
    };

    let mut consecutive_transient_errors = 0u32;
    let confirm_msg = loop {
        if current_unix_ms() > invite.expires_at_ms || tokio::time::Instant::now() >= deadline {
            return Err(NetError::Pairing("等待被邀请方跨网配对超时".to_string()));
        }

        let items = match client
            .exchange_pairing(invite.pairing_id, invite.pairing_secret, None, after_seq)
            .await
        {
            Ok(items) => {
                consecutive_transient_errors = 0;
                items
            }
            Err(err) if is_transient_pairing_poll_error(&err) => {
                consecutive_transient_errors = consecutive_transient_errors.saturating_add(1);
                if consecutive_transient_errors > MAX_TRANSIENT_POLL_RETRIES {
                    return Err(err);
                }
                warn!(
                    attempt = consecutive_transient_errors,
                    error = %err,
                    "邀请方跨网配对轮询遇到瞬时网络错误，退避后重试"
                );
                let backoff = compute_transient_retry_delay(
                    sleep_step,
                    consecutive_transient_errors,
                    deadline,
                );
                if backoff.is_zero() {
                    return Err(NetError::Pairing("等待被邀请方跨网配对超时".to_string()));
                }
                tokio::time::sleep(backoff).await;
                continue;
            }
            Err(err) => return Err(err),
        };

        let mut found = None;
        for item in items {
            after_seq = after_seq.max(item.seq);
            if item.sender_device_id == self_device_id {
                continue;
            }
            let msg = match open_pairing_message(&cipher, &aad, &item.payload) {
                Ok(m) => m,
                Err(err) => {
                    warn!(
                        seq = item.seq,
                        error = %err,
                        "邀请方忽略无法解密或损坏的跨网配对信箱帧"
                    );
                    continue;
                }
            };
            match msg {
                PairingMessage::Confirm { .. } => {
                    found = Some(msg);
                    break;
                }
                PairingMessage::Rejected { reason, .. } => {
                    return Err(NetError::SecurityBlocked(format!(
                        "relay_pairing_rejected_by_invitee:{reason}"
                    )));
                }
                _ => {}
            }
        }
        if let Some(msg) = found {
            break msg;
        }
        tokio::time::sleep(sleep_step).await;
    };

    // 3. 严校被邀请方自签名并计算 6 位核对码。
    let verification_code = inviter_verify_confirm_code(&hello, &confirm_msg)?;
    let confirm_session_id = match &confirm_msg {
        PairingMessage::Confirm { session_id, .. } => *session_id,
        _ => unreachable!(),
    };

    // 若注册了 6 位 SAS 人工确认回调，必须先经用户明确确认；拒绝时发加密 Rejected 并中止。
    if let Some(confirm_cb) = on_confirm {
        let prompt = build_pairing_confirm_prompt(&confirm_msg, verification_code.clone())?;
        let approved = confirm_cb(prompt).await;
        if !approved {
            send_encrypted_rejection(
                client,
                invite,
                &cipher,
                &aad,
                confirm_session_id,
                "user_rejected_sas",
                after_seq,
            )
            .await;
            return Err(NetError::Pairing(
                "邀请方用户拒绝了跨网配对 6 位核对码确认".to_string(),
            ));
        }
    }

    // 4. 补签生成完整双签 MembershipAdd。
    let accepted_template =
        inviter_finalize_membership_add(&hello, &confirm_msg, inviter_keys, &[])?;

    let (session_id, add_record) = match accepted_template {
        PairingMessage::Accepted {
            session_id,
            add_record,
            ..
        } => (session_id, add_record),
        _ => unreachable!(),
    };

    let add_member_record = MembershipRecord::Add(add_record.clone());
    let add_digest = add_member_record.unsigned_digest()?;
    let added_member = MemberInfo {
        membership_id: add_record.membership_id,
        identity: add_record.subject,
        display_name: add_record.display_name.clone(),
        record_digest: add_digest,
    };

    // 5. 交由上层落盘成员记录并取回最新全量组记录，端到端加密后发送给被邀请方。
    let full_records = match on_accepted(add_member_record, added_member.clone()) {
        Ok(records) => records,
        Err(reason) => {
            send_encrypted_rejection(
                client, invite, &cipher, &aad, session_id, &reason, after_seq,
            )
            .await;
            return Err(NetError::Pairing(format!(
                "邀请方落盘跨网新成员失败: {reason}"
            )));
        }
    };

    let accepted = PairingMessage::Accepted {
        session_id,
        add_record: add_record.clone(),
        group_records: full_records,
    };
    let accepted_ct = seal_pairing_message(&cipher, &aad, &accepted)?;
    let _ = client
        .exchange_pairing(
            invite.pairing_id,
            invite.pairing_secret,
            Some(accepted_ct),
            after_seq,
        )
        .await?;

    info!(member = %added_member.membership_id, "跨网端到端加密双签配对完成（邀请方）");
    Ok(RelayPairingInviterOutcome {
        added_member,
        add_record,
        verification_code,
    })
}

/// 被邀请方凭 [`RelayInviteCode`] 执行跨网端到端加密双签配对全流程：
/// 拉取解密 `Hello` -> 强校验邀请方设备 ID -> 发送加密 `Confirm` -> 检查随行及轮询拉取双签 `Accepted`。
pub async fn invitee_run_relay_pairing(
    client: &RelayClient,
    invite: &RelayInviteCode,
    invitee_keys: &DeviceKeyMaterial,
    invitee_display_name: impl Into<String>,
    poll_interval: Duration,
    timeout: Duration,
) -> NetResult<RelayPairingCompleted> {
    if invite.protocol != PROTOCOL_VERSION {
        return Err(NetError::SecurityBlocked(
            "relay_invite_protocol_incompatible".to_string(),
        ));
    }
    if invite.e2ee_key == [0u8; 32] {
        return Err(NetError::SecurityBlocked(
            "relay_invite_missing_e2ee_key".to_string(),
        ));
    }
    if current_unix_ms() > invite.expires_at_ms {
        return Err(NetError::Pairing("跨网配对邀请码已过期".to_string()));
    }
    // 若邀请码携带服务端长期公钥，强制与中转客户端当前服务端公钥对齐并钉扎，防带外信任被篡改。
    if let Some(expected_pub) = invite.server_identity_pub {
        validate_server_identity_pubkey(&expected_pub)?;
        client.enforce_expected_server_pubkey(expected_pub).await?;
    }

    let cipher = derive_pairing_channel_cipher(
        &invite.e2ee_key,
        &invite.pairing_id,
        &invite.pairing_secret,
    )?;
    let aad = build_pairing_aad(&invite.pairing_id, &invite.inviter_device_id);
    let self_device_id = DeviceId(invitee_keys.device_id());

    let deadline = tokio::time::Instant::now() + timeout;
    let sleep_step = if poll_interval.is_zero() {
        DEFAULT_RELAY_PAIRING_POLL_INTERVAL
    } else {
        poll_interval
    };

    // 1. 轮询等待邀请方发出的端到端加密 Hello，并强绑定邀请方 device_id。
    let mut after_seq = 0u64;
    let mut consecutive_transient_errors = 0u32;
    let hello_msg = loop {
        if current_unix_ms() > invite.expires_at_ms || tokio::time::Instant::now() >= deadline {
            return Err(NetError::Pairing("等待邀请方 Hello 超时".to_string()));
        }
        let items = match client
            .exchange_pairing(invite.pairing_id, invite.pairing_secret, None, after_seq)
            .await
        {
            Ok(items) => {
                consecutive_transient_errors = 0;
                items
            }
            Err(err) if is_transient_pairing_poll_error(&err) => {
                consecutive_transient_errors = consecutive_transient_errors.saturating_add(1);
                if consecutive_transient_errors > MAX_TRANSIENT_POLL_RETRIES {
                    return Err(err);
                }
                warn!(
                    attempt = consecutive_transient_errors,
                    error = %err,
                    "被邀请方等待 Hello 遇到瞬时网络错误，退避后重试"
                );
                let backoff = compute_transient_retry_delay(
                    sleep_step,
                    consecutive_transient_errors,
                    deadline,
                );
                if backoff.is_zero() {
                    return Err(NetError::Pairing("等待邀请方 Hello 超时".to_string()));
                }
                tokio::time::sleep(backoff).await;
                continue;
            }
            Err(err) => return Err(err),
        };

        let mut found = None;
        for item in items {
            after_seq = after_seq.max(item.seq);
            if item.sender_device_id == self_device_id {
                continue;
            }
            let msg = match open_pairing_message(&cipher, &aad, &item.payload) {
                Ok(m) => m,
                Err(err) => {
                    warn!(
                        seq = item.seq,
                        error = %err,
                        "被邀请方等待 Hello 时忽略损坏或无法解密的信箱帧"
                    );
                    continue;
                }
            };
            if matches!(msg, PairingMessage::Hello { .. }) {
                if item.sender_device_id != invite.inviter_device_id {
                    return Err(NetError::SecurityBlocked(
                        "relay_pairing_sender_device_mismatch".to_string(),
                    ));
                }
                found = Some(msg);
                break;
            }
        }
        if let Some(msg) = found {
            break msg;
        }
        tokio::time::sleep(sleep_step).await;
    };

    let (session_id, expected_group_id, inviter_membership_id) = match &hello_msg {
        PairingMessage::Hello {
            session_id,
            group_id,
            inviter_identity,
            inviter_membership_id,
            ..
        } => {
            if DeviceId(inviter_identity.device_id) != invite.inviter_device_id {
                return Err(NetError::SecurityBlocked(
                    "relay_pairing_inviter_identity_mismatch".to_string(),
                ));
            }
            (*session_id, *group_id, *inviter_membership_id)
        }
        _ => unreachable!(),
    };

    // 2. 构造自签 Confirm 并端到端加密投递至引导信箱。
    let (confirm_msg, verification_code) = invitee_prepare_confirm(
        &hello_msg,
        invitee_keys,
        invitee_display_name,
        current_unix_ms(),
    )?;
    let expected_membership_id = match &confirm_msg {
        PairingMessage::Confirm { membership_id, .. } => *membership_id,
        _ => unreachable!(),
    };

    let confirm_ct = seal_pairing_message(&cipher, &aad, &confirm_msg)?;
    let reply_items = client
        .exchange_pairing(
            invite.pairing_id,
            invite.pairing_secret,
            Some(confirm_ct),
            after_seq,
        )
        .await?;

    // 关键竞态修复：发 Confirm 返回的 reply_items 可能已包含邀请方火速回发的 Accepted/Rejected，
    // 必须立刻解析，绝不能仅推进 after_seq 将其静默丢弃！
    let mut immediate_outcome =
        inspect_invitee_outcome_items(&reply_items, self_device_id, &cipher, &aad, &mut after_seq)?;

    // 3. 若随行响应尚未包含 Accepted，则轮询等待邀请方发回端到端加密双签 Accepted（或 Rejected）。
    consecutive_transient_errors = 0;
    let accepted_msg = loop {
        if let Some(msg) = immediate_outcome.take() {
            break msg;
        }
        if current_unix_ms() > invite.expires_at_ms || tokio::time::Instant::now() >= deadline {
            return Err(NetError::Pairing(
                "等待邀请方双签 Accepted 超时".to_string(),
            ));
        }
        let items = match client
            .exchange_pairing(invite.pairing_id, invite.pairing_secret, None, after_seq)
            .await
        {
            Ok(items) => {
                consecutive_transient_errors = 0;
                items
            }
            Err(err) if is_transient_pairing_poll_error(&err) => {
                consecutive_transient_errors = consecutive_transient_errors.saturating_add(1);
                if consecutive_transient_errors > MAX_TRANSIENT_POLL_RETRIES {
                    return Err(err);
                }
                warn!(
                    attempt = consecutive_transient_errors,
                    error = %err,
                    "被邀请方等待 Accepted 遇到瞬时网络错误，退避后重试"
                );
                let backoff = compute_transient_retry_delay(
                    sleep_step,
                    consecutive_transient_errors,
                    deadline,
                );
                if backoff.is_zero() {
                    return Err(NetError::Pairing(
                        "等待邀请方双签 Accepted 超时".to_string(),
                    ));
                }
                tokio::time::sleep(backoff).await;
                continue;
            }
            Err(err) => return Err(err),
        };

        if let Some(msg) =
            inspect_invitee_outcome_items(&items, self_device_id, &cipher, &aad, &mut after_seq)?
        {
            break msg;
        }
        tokio::time::sleep(sleep_step).await;
    };

    let (verified_add, group_records) = invitee_verify_accepted(
        &accepted_msg,
        &session_id,
        expected_group_id,
        expected_membership_id,
    )?;
    if verified_add.subject.device_id != invitee_keys.device_id() {
        return Err(NetError::SecurityBlocked(
            "relay_pairing_subject_device_mismatch".to_string(),
        ));
    }

    info!(
        assigned = %verified_add.membership_id,
        "跨网端到端加密双签配对完成（被邀请方）"
    );
    Ok(RelayPairingCompleted {
        assigned_membership_id: verified_add.membership_id,
        inviter_membership_id,
        group_records,
        verification_code,
    })
}

/// 扫描一批中转信箱条目，推进 `after_seq` 并提取 `Accepted` 或遇到 `Rejected` 时立即返回安全错误；
/// 单条损坏/解密失败的条目仅记录告警并安全跳过。
fn inspect_invitee_outcome_items(
    items: &[PairingRelayItem],
    self_device_id: DeviceId,
    cipher: &LocalStorageCipher,
    aad: &[u8],
    after_seq: &mut u64,
) -> NetResult<Option<PairingMessage>> {
    for item in items {
        *after_seq = (*after_seq).max(item.seq);
        if item.sender_device_id == self_device_id {
            continue;
        }
        let msg = match open_pairing_message(cipher, aad, &item.payload) {
            Ok(m) => m,
            Err(err) => {
                warn!(
                    seq = item.seq,
                    error = %err,
                    "被邀请方忽略损坏或无法解密的跨网配对响应帧"
                );
                continue;
            }
        };
        match msg {
            PairingMessage::Accepted { .. } => return Ok(Some(msg)),
            PairingMessage::Rejected { reason, .. } => {
                return Err(NetError::SecurityBlocked(format!(
                    "relay_pairing_rejected:{reason}"
                )));
            }
            _ => {}
        }
    }
    Ok(None)
}

/// 尽力向对端发送端到端加密的 [`PairingMessage::Rejected`] 通知。
async fn send_encrypted_rejection(
    client: &RelayClient,
    invite: &RelayInviteCode,
    cipher: &LocalStorageCipher,
    aad: &[u8],
    session_id: [u8; 16],
    reason: &str,
    after_seq: u64,
) {
    let rejected = PairingMessage::Rejected {
        session_id,
        reason: reason.to_string(),
    };
    if let Ok(rej_ct) = seal_pairing_message(cipher, aad, &rejected) {
        let _ = client
            .exchange_pairing(
                invite.pairing_id,
                invite.pairing_secret,
                Some(rej_ct),
                after_seq,
            )
            .await;
    }
}

/// 判断跨网配对轮询错误是否属于可有限退避重试的瞬时网络故障。
fn is_transient_pairing_poll_error(err: &NetError) -> bool {
    matches!(
        err,
        NetError::NetworkRetryable(_)
            | NetError::Io(_)
            | NetError::RelayRejected {
                retryable: true,
                ..
            }
    )
}

/// 计算跨网配对瞬时网络错误退避时长，不超过剩余截止时间与上限。
fn compute_transient_retry_delay(
    base_step: Duration,
    attempt: u32,
    deadline: tokio::time::Instant,
) -> Duration {
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
        return Duration::ZERO;
    }
    let shift = attempt.saturating_sub(1).min(4);
    let mult = 1u32 << shift;
    let raw = base_step
        .saturating_mul(mult)
        .min(MAX_TRANSIENT_RETRY_BACKOFF);
    raw.min(remaining)
}

/// 由客户端带外 `e2ee_key` 与 `(pairing_id, pairing_secret)` 派生一次性 XChaCha20-Poly1305 通道加密器。
///
/// 因 `e2ee_key` 仅通过带外邀请码传递而绝不上传至中转服务端，即使恶意中转服务端掌握
/// `pairing_id` 与 `pairing_secret`，也绝对无法解密配对消息或伪造合法 `Confirm` 注入设备。
fn derive_pairing_channel_cipher(
    e2ee_key: &[u8; 32],
    pairing_id: &[u8; 16],
    pairing_secret: &[u8; 16],
) -> NetResult<LocalStorageCipher> {
    let mut seed_input = Vec::with_capacity(96);
    seed_input.extend_from_slice(b"zclip/v2/relay-pairing-seed-e2ee\0");
    seed_input.extend_from_slice(e2ee_key);
    seed_input.extend_from_slice(pairing_id);
    seed_input.extend_from_slice(pairing_secret);
    let mut seed = sha256(&seed_input);
    let cipher = LocalStorageCipher::derive(&seed, "relay-pairing-channel")?;
    // 清理栈/堆上的临时派生材料。
    seed_input.fill(0);
    seed.fill(0);
    Ok(cipher)
}

/// 构造绑定会话与邀请方身份的 AEAD 关联认证数据（AAD）。
fn build_pairing_aad(pairing_id: &[u8; 16], inviter_device_id: &DeviceId) -> Vec<u8> {
    let mut aad = Vec::with_capacity(64);
    aad.extend_from_slice(b"zclip/v2/relay-pairing-aad\0");
    aad.extend_from_slice(pairing_id);
    aad.extend_from_slice(inviter_device_id.as_bytes());
    aad
}

/// 将 [`PairingMessage`] 编码为 CBOR 并使用通道密钥执行 XChaCha20-Poly1305 端到端加密。
fn seal_pairing_message(
    cipher: &LocalStorageCipher,
    aad: &[u8],
    msg: &PairingMessage,
) -> NetResult<Vec<u8>> {
    let mut plain = Vec::new();
    ciborium::into_writer(msg, &mut plain)
        .map_err(|e| NetError::Codec(format!("编码跨网配对消息失败: {e}")))?;
    Ok(cipher.encrypt(&plain, aad)?)
}

/// 解密并反序列化来自引导信箱的不透明端到端加密 [`PairingMessage`]。
fn open_pairing_message(
    cipher: &LocalStorageCipher,
    aad: &[u8],
    ciphertext: &[u8],
) -> NetResult<PairingMessage> {
    let plain = cipher
        .decrypt(ciphertext, aad)
        .map_err(|_| NetError::SecurityBlocked("relay_pairing_aead_decrypt_failed".to_string()))?;
    ciborium::from_reader(plain.as_slice())
        .map_err(|e| NetError::SecurityBlocked(format!("relay_pairing_decode_failed:{e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_pairing_cipher_depends_on_out_of_band_e2ee_key() {
        let pairing_id = [0x11u8; 16];
        let pairing_secret = [0x22u8; 16];
        let key_real = [0xAAu8; 32];
        let key_server_guess = [0xBBu8; 32];
        let aad = build_pairing_aad(&pairing_id, &DeviceId([0x33u8; 32]));

        let real_cipher =
            derive_pairing_channel_cipher(&key_real, &pairing_id, &pairing_secret).unwrap();
        let fake_cipher =
            derive_pairing_channel_cipher(&key_server_guess, &pairing_id, &pairing_secret).unwrap();

        let msg = PairingMessage::Rejected {
            session_id: [0x44u8; 16],
            reason: "secret".to_string(),
        };
        let ct = seal_pairing_message(&real_cipher, &aad, &msg).unwrap();
        assert_eq!(open_pairing_message(&real_cipher, &aad, &ct).unwrap(), msg);
        // 缺少带外 e2ee_key 的恶意中转服务端即使持有 pairing_id + pairing_secret 也无法解密。
        assert!(open_pairing_message(&fake_cipher, &aad, &ct)
            .unwrap_err()
            .is_security_blocked());
    }

    #[test]
    fn relay_invite_code_decodes_legacy_payload_without_server_identity_pub() {
        #[derive(Serialize)]
        struct LegacyRelayInviteCode {
            protocol: String,
            relay_url: String,
            #[serde(with = "serde_bytes")]
            pairing_id: [u8; 16],
            #[serde(with = "serde_bytes")]
            pairing_secret: [u8; 16],
            #[serde(with = "serde_bytes")]
            e2ee_key: [u8; 32],
            inviter_device_id: DeviceId,
            short_code: String,
            expires_at_ms: u64,
        }

        let legacy = LegacyRelayInviteCode {
            protocol: PROTOCOL_VERSION.to_string(),
            relay_url: "https://relay.example.com".to_string(),
            pairing_id: [0x12; 16],
            pairing_secret: [0x34; 16],
            e2ee_key: [0x56; 32],
            inviter_device_id: DeviceId([0x78; 32]),
            short_code: "123456".to_string(),
            expires_at_ms: 1_900_000_000_000,
        };
        let mut buf = Vec::new();
        ciborium::into_writer(&legacy, &mut buf).unwrap();
        let raw = format!("{RELAY_INVITE_PREFIX}{}", BASE64_URL.encode(buf));
        let decoded = RelayInviteCode::decode_string(&raw).unwrap();
        assert_eq!(decoded.server_identity_pub, None);
        assert_eq!(decoded.relay_url, "https://relay.example.com");
    }
}
