//! 局域网 6 位核对码配对协商与双签 `MembershipAdd` 辅助模块。
//!
//! 流程概述：
//! 1. 邀请方发送 [`PairingMessage::Hello`]（附带组 ID、邀请方公开身份与随机 `inviter_nonce`）；
//! 2. 被邀请方生成 `invitee_nonce`，合并派生 `session_nonce` 后独立计算 6 位十进制核对码，
//!    并用自身 Ed25519 私钥签发 `subject_signature`，返回 [`PairingMessage::Confirm`]；
//! 3. 邀请方校验被邀请方公钥绑定与 `subject_signature`，独立计算同一 6 位核对码；
//! 4. 双方用户口头或目视确认 6 位核对码一致后，邀请方补签 `inviter_signature`
//!    生成完整合法的双签 [`MembershipAdd`] 并返回 [`PairingMessage::Accepted`]；
//!    任一方否认则返回 [`PairingMessage::Rejected`]，绝不将未确认设备加入同步组。

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use zclip_crypto::identity::{DeviceKeyMaterial, DevicePublicIdentity};
use zclip_crypto::signing::{sign_canonical, verify_canonical};
use zclip_crypto::{random_bytes, sha256};
use zclip_protocol::membership::{evaluate_group_records, MembershipAdd, MembershipRecord};
use zclip_protocol::types::{
    DeviceId, Digest32, GroupId, MembershipId, OperationId, Signature64, MAX_RECORD_DEPS,
    PROTOCOL_VERSION,
};

use crate::error::{NetError, NetResult};

/// 6 位 SAS 核对码人工确认提示信息（供桌面端/CLI 弹窗展示给用户核对）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingConfirmPrompt {
    /// 配对会话唯一标识。
    pub session_id: [u8; 16],
    /// 对端设备展示名称。
    pub peer_name: String,
    /// 对端设备标识短指纹（前 8 字节十六进制，16 字符）。
    pub peer_device_short_id: String,
    /// 双方独立派生出的 6 位十进制 SAS 核对码。
    pub verification_code: String,
}

/// 6 位 SAS 核对码异步人工确认回调类型。
///
/// 返回 `true` 表示用户确认 6 位核对码一致并同意授权入组；返回 `false` 表示拒绝并中止配对。
pub type PairingSasConfirmCallback =
    Arc<dyn Fn(PairingConfirmPrompt) -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

/// 根据被邀请方 `Confirm` 帧与计算出的 6 位核对码构造 [`PairingConfirmPrompt`]。
pub(crate) fn build_pairing_confirm_prompt(
    confirm: &PairingMessage,
    verification_code: String,
) -> NetResult<PairingConfirmPrompt> {
    let PairingMessage::Confirm {
        session_id,
        invitee_identity,
        invitee_display_name,
        ..
    } = confirm
    else {
        return Err(NetError::Pairing("期望收到 Confirm 消息".to_string()));
    };

    Ok(PairingConfirmPrompt {
        session_id: *session_id,
        peer_name: invitee_display_name.clone(),
        peer_device_short_id: hex::encode(&invitee_identity.device_id[..8]),
        verification_code,
    })
}

/// 确定性计算 6 位十进制配对核对码（`"000000"..="999999"`）。
///
/// 绑定协议域前缀、邀请方设备 ID、被邀请方设备 ID 与会话随机数，
/// 双方独立计算必然得到完全相同的 6 位数字。
pub fn compute_verification_code(
    inviter_device_id: &DeviceId,
    invitee_device_id: &DeviceId,
    session_nonce: &[u8; 16],
) -> String {
    const DOMAIN: &[u8] = b"zclip/v2/pairing-sas\0";
    let mut input = Vec::with_capacity(DOMAIN.len() + 32 + 32 + 16);
    input.extend_from_slice(DOMAIN);
    input.extend_from_slice(inviter_device_id.as_bytes());
    input.extend_from_slice(invitee_device_id.as_bytes());
    input.extend_from_slice(session_nonce);

    let digest = sha256(&input);
    let raw = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
    let code = raw % 1_000_000;
    format!("{code:06}")
}

/// 将邀请方随机数与被邀请方随机数混合派生 16 字节会话随机数，防止单方操控核对码。
pub fn derive_session_nonce(inviter_nonce: &[u8; 16], invitee_nonce: &[u8; 16]) -> [u8; 16] {
    const DOMAIN: &[u8] = b"zclip/v2/pairing-session-nonce\0";
    let mut input = Vec::with_capacity(DOMAIN.len() + 32);
    input.extend_from_slice(DOMAIN);
    input.extend_from_slice(inviter_nonce);
    input.extend_from_slice(invitee_nonce);
    let digest = sha256(&input);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

/// 局域网（或跨网引导）配对协商消息协议。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PairingMessage {
    /// 邀请方发起的配对邀约。
    Hello {
        /// 协议版本（必须为 `zclip/v2`）。
        protocol: String,
        /// 配对会话唯一标识。
        #[serde(with = "serde_bytes")]
        session_id: [u8; 16],
        /// 目标同步组标识。
        group_id: GroupId,
        /// 邀请方当前有效入组标识。
        inviter_membership_id: MembershipId,
        /// 邀请方公开身份。
        inviter_identity: DevicePublicIdentity,
        /// 邀请方展示名称。
        inviter_display_name: String,
        /// 邀请方随机挑战数（16 字节）。
        #[serde(with = "serde_bytes")]
        inviter_nonce: [u8; 16],
        /// 邀请方当前组因果依赖前沿摘要列表（不超过 16 条）。
        deps: Vec<Digest32>,
    },
    /// 被邀请方回传身份、随机数与自身 `subject_signature` 确认。
    Confirm {
        /// 配对会话唯一标识。
        #[serde(with = "serde_bytes")]
        session_id: [u8; 16],
        /// 被邀请方公开身份。
        invitee_identity: DevicePublicIdentity,
        /// 被邀请方展示名称。
        invitee_display_name: String,
        /// 被邀请方随机挑战数（16 字节）。
        #[serde(with = "serde_bytes")]
        invitee_nonce: [u8; 16],
        /// 本次加入记录操作标识。
        op_id: OperationId,
        /// 为被邀请方分配的新一轮入组标识。
        membership_id: MembershipId,
        /// 加入记录创建时间戳（Unix 毫秒）。
        created_at_ms: u64,
        /// 被邀请方对未签名 `MembershipAdd` 的 Ed25519 签名（`kind="membership-add", role="subject"`）。
        subject_signature: Signature64,
    },
    /// 双方核对码确认一致后，邀请方补签 `inviter_signature` 下发的双签入组结果。
    Accepted {
        /// 配对会话唯一标识。
        #[serde(with = "serde_bytes")]
        session_id: [u8; 16],
        /// 完整的双签 `MembershipAdd` 记录。
        add_record: MembershipAdd,
        /// 当前同步组完整成员变更记录（供被邀请方本地确定性验签求值后直接入组）。
        group_records: Vec<MembershipRecord>,
    },
    /// 任一方核对码不一致或主动取消时返回的拒绝消息。
    Rejected {
        /// 配对会话唯一标识。
        #[serde(with = "serde_bytes")]
        session_id: [u8; 16],
        /// 脱敏拒绝原因码。
        reason: String,
    },
}

/// 与 `zclip-protocol::membership::UnsignedAdd` 字段完全对齐的规范待签名结构。
#[derive(Serialize)]
struct UnsignedMembershipAdd<'a> {
    op_id: OperationId,
    group_id: GroupId,
    membership_id: MembershipId,
    subject: &'a DevicePublicIdentity,
    display_name: &'a str,
    inviter_membership_id: MembershipId,
    deps: &'a [Digest32],
    created_at_ms: u64,
}

/// 邀请方构造配对起始 [`PairingMessage::Hello`] 消息。
pub fn create_pairing_hello(
    group_id: GroupId,
    inviter_membership_id: MembershipId,
    inviter_keys: &DeviceKeyMaterial,
    inviter_display_name: impl Into<String>,
    deps: Vec<Digest32>,
) -> NetResult<PairingMessage> {
    if deps.len() > MAX_RECORD_DEPS {
        return Err(NetError::Pairing(format!(
            "因果依赖数量 {} 超出协议上限 {MAX_RECORD_DEPS}",
            deps.len()
        )));
    }
    Ok(PairingMessage::Hello {
        protocol: PROTOCOL_VERSION.to_string(),
        session_id: random_bytes::<16>(),
        group_id,
        inviter_membership_id,
        inviter_identity: inviter_keys.public_identity(),
        inviter_display_name: inviter_display_name.into(),
        inviter_nonce: random_bytes::<16>(),
        deps,
    })
}

/// 被邀请方处理 [`PairingMessage::Hello`]，返回待发送的 [`PairingMessage::Confirm`] 与 6 位核对码。
pub fn invitee_prepare_confirm(
    hello: &PairingMessage,
    invitee_keys: &DeviceKeyMaterial,
    invitee_display_name: impl Into<String>,
    now_ms: u64,
) -> NetResult<(PairingMessage, String)> {
    let PairingMessage::Hello {
        protocol,
        session_id,
        group_id,
        inviter_membership_id,
        inviter_identity,
        inviter_nonce,
        deps,
        ..
    } = hello
    else {
        return Err(NetError::Pairing("期望收到 Hello 消息".to_string()));
    };

    if protocol != PROTOCOL_VERSION {
        return Err(NetError::SecurityBlocked(format!(
            "不兼容的配对协议版本: {protocol}"
        )));
    }
    inviter_identity.verify_binding()?;
    if deps.len() > MAX_RECORD_DEPS {
        return Err(NetError::SecurityBlocked(
            "配对 Hello 依赖数超限".to_string(),
        ));
    }

    let invitee_identity = invitee_keys.public_identity();
    let invitee_display_name = invitee_display_name.into();
    let invitee_nonce = random_bytes::<16>();
    let op_id = OperationId::random();
    let membership_id = MembershipId::random();

    // 使用与 zclip-protocol 完全一致的域分离签名参数签署 subject_signature。
    let unsigned = UnsignedMembershipAdd {
        op_id,
        group_id: *group_id,
        membership_id,
        subject: &invitee_identity,
        display_name: &invitee_display_name,
        inviter_membership_id: *inviter_membership_id,
        deps,
        created_at_ms: now_ms,
    };
    let subject_sig = sign_canonical(
        &invitee_keys.signing_key(),
        "membership-add",
        "subject",
        &unsigned,
    )?;

    let session_nonce = derive_session_nonce(inviter_nonce, &invitee_nonce);
    let code = compute_verification_code(
        &DeviceId(inviter_identity.device_id),
        &DeviceId(invitee_identity.device_id),
        &session_nonce,
    );

    let confirm = PairingMessage::Confirm {
        session_id: *session_id,
        invitee_identity,
        invitee_display_name,
        invitee_nonce,
        op_id,
        membership_id,
        created_at_ms: now_ms,
        subject_signature: Signature64(subject_sig),
    };
    Ok((confirm, code))
}

/// 邀请方验证 [`PairingMessage::Confirm`] 的公钥绑定与被邀请方签名，并计算同一 6 位核对码。
pub fn inviter_verify_confirm_code(
    hello: &PairingMessage,
    confirm: &PairingMessage,
) -> NetResult<String> {
    let PairingMessage::Hello {
        session_id: hello_sid,
        group_id,
        inviter_membership_id,
        inviter_identity,
        inviter_nonce,
        deps,
        ..
    } = hello
    else {
        return Err(NetError::Pairing("缺少对应的 Hello 上下文".to_string()));
    };

    let PairingMessage::Confirm {
        session_id: confirm_sid,
        invitee_identity,
        invitee_display_name,
        invitee_nonce,
        op_id,
        membership_id,
        created_at_ms,
        subject_signature,
    } = confirm
    else {
        return Err(NetError::Pairing("期望收到 Confirm 消息".to_string()));
    };

    if hello_sid != confirm_sid {
        return Err(NetError::SecurityBlocked("配对会话 ID 不匹配".to_string()));
    }
    invitee_identity.verify_binding()?;

    let unsigned = UnsignedMembershipAdd {
        op_id: *op_id,
        group_id: *group_id,
        membership_id: *membership_id,
        subject: invitee_identity,
        display_name: invitee_display_name,
        inviter_membership_id: *inviter_membership_id,
        deps,
        created_at_ms: *created_at_ms,
    };
    verify_canonical(
        &invitee_identity.signing_public_key,
        "membership-add",
        "subject",
        &unsigned,
        &subject_signature.0,
    )?;

    let session_nonce = derive_session_nonce(inviter_nonce, invitee_nonce);
    Ok(compute_verification_code(
        &DeviceId(inviter_identity.device_id),
        &DeviceId(invitee_identity.device_id),
        &session_nonce,
    ))
}

/// 双方确认 6 位核对码无误后，邀请方补签 `inviter_signature` 生成合法双签 [`MembershipAdd`]，
/// 并构造 [`PairingMessage::Accepted`]（同时执行组状态机自检确保记录合法有效）。
pub fn inviter_finalize_membership_add(
    hello: &PairingMessage,
    confirm: &PairingMessage,
    inviter_keys: &DeviceKeyMaterial,
    existing_group_records: &[MembershipRecord],
) -> NetResult<PairingMessage> {
    // 先重新核验 Confirm 的完整性与被邀请方签名。
    let _ = inviter_verify_confirm_code(hello, confirm)?;

    let PairingMessage::Hello {
        session_id,
        group_id,
        inviter_membership_id,
        inviter_identity,
        deps,
        ..
    } = hello
    else {
        return Err(NetError::Pairing("缺少对应的 Hello 上下文".to_string()));
    };

    let PairingMessage::Confirm {
        invitee_identity,
        invitee_display_name,
        op_id,
        membership_id,
        created_at_ms,
        subject_signature,
        ..
    } = confirm
    else {
        return Err(NetError::Pairing("缺少对应的 Confirm 上下文".to_string()));
    };

    if inviter_keys.public_identity() != *inviter_identity {
        return Err(NetError::SecurityBlocked(
            "邀请方私钥与 Hello 中声明的公开身份不一致".to_string(),
        ));
    }

    let unsigned = UnsignedMembershipAdd {
        op_id: *op_id,
        group_id: *group_id,
        membership_id: *membership_id,
        subject: invitee_identity,
        display_name: invitee_display_name,
        inviter_membership_id: *inviter_membership_id,
        deps,
        created_at_ms: *created_at_ms,
    };
    let inviter_sig = sign_canonical(
        &inviter_keys.signing_key(),
        "membership-add",
        "inviter",
        &unsigned,
    )?;

    let add_record = MembershipAdd {
        op_id: *op_id,
        group_id: *group_id,
        membership_id: *membership_id,
        subject: *invitee_identity,
        display_name: invitee_display_name.clone(),
        inviter_membership_id: *inviter_membership_id,
        deps: deps.clone(),
        created_at_ms: *created_at_ms,
        inviter_signature: Signature64(inviter_sig),
        subject_signature: *subject_signature,
    };

    let mut group_records = existing_group_records.to_vec();
    group_records.push(MembershipRecord::Add(add_record.clone()));

    // 若提供了既有组记录（含创世记录），通过协议层状态机立即自检新成员是否已合法生效。
    if !existing_group_records.is_empty() {
        let state = evaluate_group_records(&group_records)?;
        if !state.is_active(&add_record.membership_id) {
            return Err(NetError::SecurityBlocked(
                "生成的双签 MembershipAdd 未能通过组状态机授权求值".to_string(),
            ));
        }
    }

    Ok(PairingMessage::Accepted {
        session_id: *session_id,
        add_record,
        group_records,
    })
}

/// 被邀请方核验 [`PairingMessage::Accepted`] 中的双签入组记录与组历史记录一致性。
pub fn invitee_verify_accepted(
    accepted: &PairingMessage,
    expected_session_id: &[u8; 16],
    expected_group_id: GroupId,
    expected_membership_id: MembershipId,
) -> NetResult<(MembershipAdd, Vec<MembershipRecord>)> {
    let PairingMessage::Accepted {
        session_id,
        add_record,
        group_records,
    } = accepted
    else {
        return Err(NetError::Pairing("期望收到 Accepted 消息".to_string()));
    };

    if session_id != expected_session_id {
        return Err(NetError::SecurityBlocked(
            "Accepted 会话 ID 不匹配".to_string(),
        ));
    }
    if add_record.group_id != expected_group_id
        || add_record.membership_id != expected_membership_id
    {
        return Err(NetError::SecurityBlocked(
            "Accepted 中的组标识或入组标识与协商不一致".to_string(),
        ));
    }

    let state = evaluate_group_records(group_records)?;
    if state.group_id != expected_group_id || !state.is_active(&expected_membership_id) {
        return Err(NetError::SecurityBlocked(
            "Accepted 组记录求值后本机未取得有效成员资格".to_string(),
        ));
    }

    Ok((add_record.clone(), group_records.clone()))
}
