//! 跨网端到端加密双签配对模块（`zclip-relay://`）。
//!
//! 安全架构与信任边界：
//! - 远程中转服务端仅提供有限时长的引导信箱（`/v1/pairing/session` 与 `/v1/pairing/exchange`），
//!   **绝不审批成员、绝不持有组密钥、绝不获知成员明文名称或组记录**；
//! - 邀请方与被邀请方基于 `pairing_id || pairing_secret` 通过 HKDF-SHA256 派生一次性通道密钥，
//!   所有经中转交换的 [`PairingMessage`]（`Hello` / `Confirm` / `Accepted` / `Rejected`）
//!   均使用 XChaCha20-Poly1305 + 绑定 `(pairing_id, inviter_device_id)` 的 AAD 端到端加密；
//! - 严格复用 [`crate::pairing`] 的 6 位核对码与双签 `MembershipAdd` 校验，
//!   并将邀请方 `inviter_device_id` 锚定在 [`RelayInviteCode`] 中防止中转服务端掉包身份。

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64_URL;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use tracing::info;
use zclip_crypto::e2ee::LocalStorageCipher;
use zclip_crypto::identity::DeviceKeyMaterial;
use zclip_crypto::sha256;
use zclip_protocol::membership::{MemberInfo, MembershipAdd, MembershipRecord};
use zclip_protocol::types::{DeviceId, Digest32, GroupId, MembershipId, PROTOCOL_VERSION};

use crate::error::{NetError, NetResult};
use crate::lan::current_unix_ms;
use crate::pairing::{
    create_pairing_hello, invitee_prepare_confirm, invitee_verify_accepted,
    inviter_finalize_membership_add, inviter_verify_confirm_code, PairingMessage,
};
use crate::relay_client::RelayClient;

/// 跨网配对邀请码字符串前缀。
pub const RELAY_INVITE_PREFIX: &str = "zclip-relay://";

/// 跨网配对引导会话默认有效期（5 分钟，单位毫秒）。
pub const DEFAULT_RELAY_PAIRING_TTL_MS: u64 = 5 * 60 * 1000;

/// 跨网配对轮询中转信箱的默认间隔。
pub const DEFAULT_RELAY_PAIRING_POLL_INTERVAL: Duration = Duration::from_millis(300);

/// 跨网配对邀请码结构（序列化为紧凑可复制的 `zclip-relay://<base64url>`）。
///
/// `Debug` 实现严格脱敏 `pairing_secret`，严禁在日志中暴露配对秘密。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayInviteCode {
    /// 协议版本（必须为 `zclip/v2`）。
    pub protocol: String,
    /// 自建远程中转服务端基础地址。
    pub relay_url: String,
    /// 中转服务端签发的跨网配对引导会话 ID（16 字节）。
    #[serde(with = "serde_bytes")]
    pub pairing_id: [u8; 16],
    /// 跨网配对引导口令（16 字节，同时用于端到端加密保护中转配对载荷）。
    #[serde(with = "serde_bytes")]
    pub pairing_secret: [u8; 16],
    /// 邀请方设备标识（被邀请方强绑定校验，杜绝中转服务端掉包邀请方身份）。
    pub inviter_device_id: DeviceId,
    /// 6 位展示核对短码。
    pub short_code: String,
    /// 邀请过期时间戳（Unix 毫秒）。
    pub expires_at_ms: u64,
}

impl fmt::Debug for RelayInviteCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayInviteCode")
            .field("protocol", &self.protocol)
            .field("relay_url", &self.relay_url)
            .field("pairing_id", &hex::encode(self.pairing_id))
            .field("pairing_secret", &"[REDACTED]")
            .field("inviter_device_id", &self.inviter_device_id)
            .field("short_code", &self.short_code)
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

impl RelayInviteCode {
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
        Ok(code)
    }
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

/// 邀请方向自建中转申请跨网配对引导会话，生成带端到端加密秘密的 [`RelayInviteCode`]。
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
    Ok(RelayInviteCode {
        protocol: PROTOCOL_VERSION.to_string(),
        relay_url: client.config().base_url.clone(),
        pairing_id: resp.pairing_id,
        pairing_secret: resp.pairing_secret,
        inviter_device_id: DeviceId(inviter_keys.device_id()),
        short_code: resp.short_code,
        expires_at_ms: resp.expires_at_ms,
    })
}

/// 邀请方执行端到端加密跨网双签配对全流程：发送加密 `Hello` -> 轮询等待 `Confirm` -> 验签补签并发送加密 `Accepted`。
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
    if invite.protocol != PROTOCOL_VERSION {
        return Err(NetError::SecurityBlocked(
            "relay_invite_protocol_incompatible".to_string(),
        ));
    }
    let self_device_id = DeviceId(inviter_keys.device_id());
    if self_device_id != invite.inviter_device_id {
        return Err(NetError::SecurityBlocked(
            "relay_invite_inviter_mismatch".to_string(),
        ));
    }

    let cipher = derive_pairing_channel_cipher(&invite.pairing_id, &invite.pairing_secret)?;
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

    // 2. 轮询等待被邀请方的端到端加密 Confirm 消息。
    let deadline = tokio::time::Instant::now() + timeout;
    let sleep_step = if poll_interval.is_zero() {
        DEFAULT_RELAY_PAIRING_POLL_INTERVAL
    } else {
        poll_interval
    };

    let confirm_msg = loop {
        if current_unix_ms() > invite.expires_at_ms || tokio::time::Instant::now() >= deadline {
            return Err(NetError::Pairing("等待被邀请方跨网配对超时".to_string()));
        }

        let items = client
            .exchange_pairing(invite.pairing_id, invite.pairing_secret, None, after_seq)
            .await?;

        let mut found = None;
        for item in items {
            after_seq = after_seq.max(item.seq);
            if item.sender_device_id == self_device_id {
                continue;
            }
            let msg = open_pairing_message(&cipher, &aad, &item.payload)?;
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

    // 3. 严校被邀请方自签名并计算 6 位核对码，随后补签生成完整双签 MembershipAdd。
    let verification_code = inviter_verify_confirm_code(&hello, &confirm_msg)?;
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

    // 4. 交由上层落盘成员记录并取回最新全量组记录，端到端加密后发送给被邀请方。
    let full_records = match on_accepted(add_member_record, added_member.clone()) {
        Ok(records) => records,
        Err(reason) => {
            let rejected = PairingMessage::Rejected {
                session_id,
                reason: reason.clone(),
            };
            if let Ok(rej_ct) = seal_pairing_message(&cipher, &aad, &rejected) {
                let _ = client
                    .exchange_pairing(
                        invite.pairing_id,
                        invite.pairing_secret,
                        Some(rej_ct),
                        after_seq,
                    )
                    .await;
            }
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
/// 拉取解密 `Hello` -> 强校验邀请方设备 ID -> 发送加密 `Confirm` -> 拉取并验签双签 `Accepted`。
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
    if current_unix_ms() > invite.expires_at_ms {
        return Err(NetError::Pairing("跨网配对邀请码已过期".to_string()));
    }

    let cipher = derive_pairing_channel_cipher(&invite.pairing_id, &invite.pairing_secret)?;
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
    let hello_msg = loop {
        if current_unix_ms() > invite.expires_at_ms || tokio::time::Instant::now() >= deadline {
            return Err(NetError::Pairing("等待邀请方 Hello 超时".to_string()));
        }
        let items = client
            .exchange_pairing(invite.pairing_id, invite.pairing_secret, None, after_seq)
            .await?;

        let mut found = None;
        for item in items {
            after_seq = after_seq.max(item.seq);
            if item.sender_device_id == self_device_id {
                continue;
            }
            let msg = open_pairing_message(&cipher, &aad, &item.payload)?;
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
    for item in &reply_items {
        after_seq = after_seq.max(item.seq);
    }

    // 3. 轮询等待邀请方发回的端到端加密双签 Accepted（或 Rejected）。
    let accepted_msg = loop {
        if current_unix_ms() > invite.expires_at_ms || tokio::time::Instant::now() >= deadline {
            return Err(NetError::Pairing(
                "等待邀请方双签 Accepted 超时".to_string(),
            ));
        }
        let items = client
            .exchange_pairing(invite.pairing_id, invite.pairing_secret, None, after_seq)
            .await?;

        let mut found = None;
        for item in items {
            after_seq = after_seq.max(item.seq);
            if item.sender_device_id == self_device_id {
                continue;
            }
            let msg = open_pairing_message(&cipher, &aad, &item.payload)?;
            match msg {
                PairingMessage::Accepted { .. } => {
                    found = Some(msg);
                    break;
                }
                PairingMessage::Rejected { reason, .. } => {
                    return Err(NetError::SecurityBlocked(format!(
                        "relay_pairing_rejected:{reason}"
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

/// 由 `(pairing_id, pairing_secret)` 派生一次性 XChaCha20-Poly1305 通道加密器，释放时自动清零。
fn derive_pairing_channel_cipher(
    pairing_id: &[u8; 16],
    pairing_secret: &[u8; 16],
) -> NetResult<LocalStorageCipher> {
    let mut seed_input = Vec::with_capacity(64);
    seed_input.extend_from_slice(b"zclip/v2/relay-pairing-seed\0");
    seed_input.extend_from_slice(pairing_id);
    seed_input.extend_from_slice(pairing_secret);
    let seed = sha256(&seed_input);
    Ok(LocalStorageCipher::derive(&seed, "relay-pairing-channel")?)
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
