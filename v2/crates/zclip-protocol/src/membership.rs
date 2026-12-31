//! 无账号平等设备组与签名成员变更状态机。
//!
//! 核心不变量：
//! - 每台设备首次启动自动生成单机创世记录（`Genesis`），无需账号或唯一管理设备；
//! - 所有有效成员平等拥有邀请（`Add`）、移除（`Remove`）、退出（`Exit`）和补充认可（`Approval`）权限；
//! - 删除标记精确作用于 `membership_id`：删掉 `c1` 后重新配对产生的 `c2` 不受 `c1` 删除影响；
//! - 确定性合并：任意乱序、重复、分批输入的合法记录集合，求值后必然收敛到完全一致的成员视图；
//! - 并发邀请安全隔离：若邀请人在并发中被移除且其 `Add` 未被确认先于移除发生，则先隔离在待确认列表中，
//!   需由存续有效成员签发 `Approval` 后方可生效，绝不静默授予内容收发权限。

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use zclip_crypto::canonical::canonical_digest;
use zclip_crypto::identity::{derive_device_id, DeviceKeyMaterial, DevicePublicIdentity};
use zclip_crypto::signing::{sign_canonical, verify_canonical};

use crate::types::{
    DeviceId, Digest32, GroupId, MembershipId, OperationId, Signature64, MAX_GROUP_MEMBERS,
    MAX_MEMBERSHIP_LOG_RECORDS, MAX_RECORD_DEPS, PROTOCOL_VERSION,
};
use crate::{ProtocolError, ProtocolResult};

/// 创世组核心元数据，用于确定性派生 `GroupId`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupGenesisCore {
    /// 协议版本标识（固定 `zclip/v2`）。
    pub version: String,
    /// 创始设备签名公钥。
    #[serde(with = "serde_bytes")]
    pub founder_signing_key: [u8; 32],
    /// 创始随机盐值（确保同一台设备多次重置单机组产生不同 `GroupId`）。
    #[serde(with = "serde_bytes")]
    pub group_salt: [u8; 16],
    /// 创建时间戳（Unix 毫秒）。
    pub created_at_ms: u64,
}

impl GroupGenesisCore {
    /// 由创世核心确定性派生 16 字节 `GroupId`。
    pub fn derive_group_id(&self) -> ProtocolResult<GroupId> {
        let digest = canonical_digest(self)?;
        let mut id = [0u8; 16];
        id.copy_from_slice(&digest[..16]);
        Ok(GroupId(id))
    }
}

/// 创世成员记录（单机首启自动生成）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembershipGenesis {
    /// 不可变操作标识。
    pub op_id: OperationId,
    /// 组标识（必须与 `core.derive_group_id()` 一致）。
    pub group_id: GroupId,
    /// 创始成员的首轮入组标识。
    pub membership_id: MembershipId,
    /// 创始设备公开身份。
    pub subject: DevicePublicIdentity,
    /// 展示名称（仅用于界面展示，不参与信任判定）。
    pub display_name: String,
    /// 创世核心。
    pub core: GroupGenesisCore,
    /// 创始设备对本记录的自签名（同时完成公钥绑定）。
    pub subject_signature: Signature64,
}

#[derive(Serialize)]
struct UnsignedGenesis<'a> {
    op_id: OperationId,
    group_id: GroupId,
    membership_id: MembershipId,
    subject: &'a DevicePublicIdentity,
    display_name: &'a str,
    core: &'a GroupGenesisCore,
}

/// 邀请加入记录（须经邀请方与被邀请方双签确认）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembershipAdd {
    /// 不可变操作标识。
    pub op_id: OperationId,
    /// 所属同步组。
    pub group_id: GroupId,
    /// 本轮成功入组的随机唯一标识。
    pub membership_id: MembershipId,
    /// 被邀请设备的公开身份。
    pub subject: DevicePublicIdentity,
    /// 被邀请设备的展示名称。
    pub display_name: String,
    /// 邀请人当前的入组标识。
    pub inviter_membership_id: MembershipId,
    /// 因果前置依赖记录摘要列表（最多 16 条）。
    pub deps: Vec<Digest32>,
    /// 创建时间戳（Unix 毫秒）。
    pub created_at_ms: u64,
    /// 邀请方 Ed25519 签名。
    pub inviter_signature: Signature64,
    /// 被邀请方 Ed25519 签名（证明被邀请方本人确认加入并绑定其 `agreement_public_key`）。
    pub subject_signature: Signature64,
}

#[derive(Serialize)]
struct UnsignedAdd<'a> {
    op_id: OperationId,
    group_id: GroupId,
    membership_id: MembershipId,
    subject: &'a DevicePublicIdentity,
    display_name: &'a str,
    inviter_membership_id: MembershipId,
    deps: &'a [Digest32],
    created_at_ms: u64,
}

/// 存续有效成员对隔离邀请的补充认可记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembershipApproval {
    /// 不可变操作标识。
    pub op_id: OperationId,
    /// 所属同步组。
    pub group_id: GroupId,
    /// 被认可的 `MembershipAdd` 规范摘要。
    pub target_add_digest: Digest32,
    /// 被认可的新成员入组标识（防止摘要混淆）。
    pub target_membership_id: MembershipId,
    /// 批准人的入组标识。
    pub approver_membership_id: MembershipId,
    /// 因果前置依赖。
    pub deps: Vec<Digest32>,
    /// 创建时间戳（Unix 毫秒）。
    pub created_at_ms: u64,
    /// 批准人 Ed25519 签名。
    pub signature: Signature64,
}

#[derive(Serialize)]
struct UnsignedApproval<'a> {
    op_id: OperationId,
    group_id: GroupId,
    target_add_digest: Digest32,
    target_membership_id: MembershipId,
    approver_membership_id: MembershipId,
    deps: &'a [Digest32],
    created_at_ms: u64,
}

/// 移除某成员指定入组身份的签名删除标记。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembershipRemove {
    /// 不可变操作标识。
    pub op_id: OperationId,
    /// 所属同步组。
    pub group_id: GroupId,
    /// 被移除的精确入组标识（不影响该设备未来重新配对产生的新 ID）。
    pub target_membership_id: MembershipId,
    /// 执行移除的操作人入组标识。
    pub actor_membership_id: MembershipId,
    /// 因果前置依赖（若包含某 `Add` 摘要则证明该 `Add` 发生在本次移除之前）。
    pub deps: Vec<Digest32>,
    /// 创建时间戳（Unix 毫秒）。
    pub created_at_ms: u64,
    /// 操作人 Ed25519 签名。
    pub signature: Signature64,
}

#[derive(Serialize)]
struct UnsignedRemove<'a> {
    op_id: OperationId,
    group_id: GroupId,
    target_membership_id: MembershipId,
    actor_membership_id: MembershipId,
    deps: &'a [Digest32],
    created_at_ms: u64,
}

/// 成员主动退组记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembershipExit {
    /// 不可变操作标识。
    pub op_id: OperationId,
    /// 所属同步组。
    pub group_id: GroupId,
    /// 退出者的入组标识。
    pub membership_id: MembershipId,
    /// 因果前置依赖。
    pub deps: Vec<Digest32>,
    /// 创建时间戳（Unix 毫秒）。
    pub created_at_ms: u64,
    /// 退出者本人 Ed25519 签名。
    pub signature: Signature64,
}

#[derive(Serialize)]
struct UnsignedExit<'a> {
    op_id: OperationId,
    group_id: GroupId,
    membership_id: MembershipId,
    deps: &'a [Digest32],
    created_at_ms: u64,
}

/// 不可变成员变更记录枚举（按 `op_id` 幂等合并）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MembershipRecord {
    /// 创世记录。
    Genesis(MembershipGenesis),
    /// 双方确认的新成员加入记录。
    Add(MembershipAdd),
    /// 存续成员补充认可记录。
    Approval(MembershipApproval),
    /// 移除成员删除标记。
    Remove(MembershipRemove),
    /// 主动退出删除标记。
    Exit(MembershipExit),
}

impl MembershipRecord {
    /// 返回记录的唯一操作标识。
    pub fn op_id(&self) -> OperationId {
        match self {
            Self::Genesis(r) => r.op_id,
            Self::Add(r) => r.op_id,
            Self::Approval(r) => r.op_id,
            Self::Remove(r) => r.op_id,
            Self::Exit(r) => r.op_id,
        }
    }

    /// 返回记录所属的组标识。
    pub fn group_id(&self) -> GroupId {
        match self {
            Self::Genesis(r) => r.group_id,
            Self::Add(r) => r.group_id,
            Self::Approval(r) => r.group_id,
            Self::Remove(r) => r.group_id,
            Self::Exit(r) => r.group_id,
        }
    }

    /// 计算本条记录未签名体的规范 SHA-256 摘要（用于 `deps` 与 `target_add_digest` 引用）。
    pub fn unsigned_digest(&self) -> ProtocolResult<Digest32> {
        let digest = match self {
            Self::Genesis(r) => canonical_digest(&UnsignedGenesis {
                op_id: r.op_id,
                group_id: r.group_id,
                membership_id: r.membership_id,
                subject: &r.subject,
                display_name: &r.display_name,
                core: &r.core,
            })?,
            Self::Add(r) => canonical_digest(&UnsignedAdd {
                op_id: r.op_id,
                group_id: r.group_id,
                membership_id: r.membership_id,
                subject: &r.subject,
                display_name: &r.display_name,
                inviter_membership_id: r.inviter_membership_id,
                deps: &r.deps,
                created_at_ms: r.created_at_ms,
            })?,
            Self::Approval(r) => canonical_digest(&UnsignedApproval {
                op_id: r.op_id,
                group_id: r.group_id,
                target_add_digest: r.target_add_digest,
                target_membership_id: r.target_membership_id,
                approver_membership_id: r.approver_membership_id,
                deps: &r.deps,
                created_at_ms: r.created_at_ms,
            })?,
            Self::Remove(r) => canonical_digest(&UnsignedRemove {
                op_id: r.op_id,
                group_id: r.group_id,
                target_membership_id: r.target_membership_id,
                actor_membership_id: r.actor_membership_id,
                deps: &r.deps,
                created_at_ms: r.created_at_ms,
            })?,
            Self::Exit(r) => canonical_digest(&UnsignedExit {
                op_id: r.op_id,
                group_id: r.group_id,
                membership_id: r.membership_id,
                deps: &r.deps,
                created_at_ms: r.created_at_ms,
            })?,
        };
        Ok(Digest32(digest))
    }

    /// 校验本条 `Genesis` 或 `Add` 记录是否构成指定设备对 `(group_id, membership_id)` 的有效归属证明。
    ///
    /// 用于中转服务端在首次绑定路由或跨端补收时防止恶意节点抢注他人 `membership_id`。
    pub fn verify_subject_ownership(
        &self,
        expected_group_id: GroupId,
        expected_membership_id: MembershipId,
        expected_device_id: DeviceId,
        expected_signing_key: &[u8; 32],
    ) -> ProtocolResult<()> {
        match self {
            Self::Genesis(g) => {
                if g.group_id != expected_group_id || g.membership_id != expected_membership_id {
                    return Err(ProtocolError::BindingMismatch(
                        "Genesis 归属证明与目标组或入组标识不匹配".to_string(),
                    ));
                }
                if g.core.version != PROTOCOL_VERSION
                    || g.core.derive_group_id()? != expected_group_id
                    || g.core.founder_signing_key != *expected_signing_key
                {
                    return Err(ProtocolError::BindingMismatch(
                        "Genesis 创世核心与目标组或签名公钥不匹配".to_string(),
                    ));
                }
                g.subject.verify_binding()?;
                if DeviceId(g.subject.device_id) != expected_device_id
                    || g.subject.signing_public_key != *expected_signing_key
                {
                    return Err(ProtocolError::BindingMismatch(
                        "Genesis 主体设备与当前会话设备不一致".to_string(),
                    ));
                }
                let unsigned = UnsignedGenesis {
                    op_id: g.op_id,
                    group_id: g.group_id,
                    membership_id: g.membership_id,
                    subject: &g.subject,
                    display_name: &g.display_name,
                    core: &g.core,
                };
                verify_canonical(
                    expected_signing_key,
                    "membership-genesis",
                    "subject",
                    &unsigned,
                    &g.subject_signature.0,
                )?;
                Ok(())
            }
            Self::Add(a) => {
                if a.group_id != expected_group_id || a.membership_id != expected_membership_id {
                    return Err(ProtocolError::BindingMismatch(
                        "Add 归属证明与目标组或入组标识不匹配".to_string(),
                    ));
                }
                check_deps_budget(&a.deps)?;
                a.subject.verify_binding()?;
                if DeviceId(a.subject.device_id) != expected_device_id
                    || a.subject.signing_public_key != *expected_signing_key
                {
                    return Err(ProtocolError::BindingMismatch(
                        "Add 主体设备与当前会话设备不一致".to_string(),
                    ));
                }
                let unsigned = UnsignedAdd {
                    op_id: a.op_id,
                    group_id: a.group_id,
                    membership_id: a.membership_id,
                    subject: &a.subject,
                    display_name: &a.display_name,
                    inviter_membership_id: a.inviter_membership_id,
                    deps: &a.deps,
                    created_at_ms: a.created_at_ms,
                };
                verify_canonical(
                    expected_signing_key,
                    "membership-add",
                    "subject",
                    &unsigned,
                    &a.subject_signature.0,
                )?;
                Ok(())
            }
            Self::Approval(_) | Self::Remove(_) | Self::Exit(_) => Err(
                ProtocolError::Unauthorized("成员归属证明仅接受 Genesis 或 Add 记录".to_string()),
            ),
        }
    }

    /// 构造并签署创世记录。
    pub fn create_genesis(
        founder: &DeviceKeyMaterial,
        display_name: impl Into<String>,
        created_at_ms: u64,
    ) -> ProtocolResult<Self> {
        let subject = founder.public_identity();
        let core = GroupGenesisCore {
            version: PROTOCOL_VERSION.to_string(),
            founder_signing_key: subject.signing_public_key,
            group_salt: zclip_crypto::random_bytes::<16>(),
            created_at_ms,
        };
        let group_id = core.derive_group_id()?;
        let op_id = OperationId::random();
        let membership_id = MembershipId::random();
        let display_name = display_name.into();

        let unsigned = UnsignedGenesis {
            op_id,
            group_id,
            membership_id,
            subject: &subject,
            display_name: &display_name,
            core: &core,
        };
        let sig = sign_canonical(
            &founder.signing_key(),
            "membership-genesis",
            "subject",
            &unsigned,
        )?;
        Ok(Self::Genesis(MembershipGenesis {
            op_id,
            group_id,
            membership_id,
            subject,
            display_name,
            core,
            subject_signature: Signature64(sig),
        }))
    }

    /// 构造并由邀请方与被邀请方双签的成员加入记录。
    #[allow(clippy::too_many_arguments)]
    pub fn create_add(
        group_id: GroupId,
        inviter_membership_id: MembershipId,
        inviter: &DeviceKeyMaterial,
        subject_keys: &DeviceKeyMaterial,
        display_name: impl Into<String>,
        deps: Vec<Digest32>,
        created_at_ms: u64,
    ) -> ProtocolResult<Self> {
        check_deps_budget(&deps)?;
        let subject = subject_keys.public_identity();
        let op_id = OperationId::random();
        let membership_id = MembershipId::random();
        let display_name = display_name.into();

        let unsigned = UnsignedAdd {
            op_id,
            group_id,
            membership_id,
            subject: &subject,
            display_name: &display_name,
            inviter_membership_id,
            deps: &deps,
            created_at_ms,
        };
        let inviter_sig = sign_canonical(
            &inviter.signing_key(),
            "membership-add",
            "inviter",
            &unsigned,
        )?;
        let subject_sig = sign_canonical(
            &subject_keys.signing_key(),
            "membership-add",
            "subject",
            &unsigned,
        )?;

        Ok(Self::Add(MembershipAdd {
            op_id,
            group_id,
            membership_id,
            subject,
            display_name,
            inviter_membership_id,
            deps,
            created_at_ms,
            inviter_signature: Signature64(inviter_sig),
            subject_signature: Signature64(subject_sig),
        }))
    }

    /// 构造并签署存续成员对隔离加入记录的补充认可。
    pub fn create_approval(
        group_id: GroupId,
        target_add: &MembershipAdd,
        approver_membership_id: MembershipId,
        approver: &DeviceKeyMaterial,
        deps: Vec<Digest32>,
        created_at_ms: u64,
    ) -> ProtocolResult<Self> {
        check_deps_budget(&deps)?;
        let target_add_digest = MembershipRecord::Add(target_add.clone()).unsigned_digest()?;
        let op_id = OperationId::random();
        let unsigned = UnsignedApproval {
            op_id,
            group_id,
            target_add_digest,
            target_membership_id: target_add.membership_id,
            approver_membership_id,
            deps: &deps,
            created_at_ms,
        };
        let sig = sign_canonical(
            &approver.signing_key(),
            "membership-approval",
            "approver",
            &unsigned,
        )?;
        Ok(Self::Approval(MembershipApproval {
            op_id,
            group_id,
            target_add_digest,
            target_membership_id: target_add.membership_id,
            approver_membership_id,
            deps,
            created_at_ms,
            signature: Signature64(sig),
        }))
    }

    /// 构造并签署针对指定 `membership_id` 的移除记录。
    pub fn create_remove(
        group_id: GroupId,
        target_membership_id: MembershipId,
        actor_membership_id: MembershipId,
        actor: &DeviceKeyMaterial,
        deps: Vec<Digest32>,
        created_at_ms: u64,
    ) -> ProtocolResult<Self> {
        check_deps_budget(&deps)?;
        let op_id = OperationId::random();
        let unsigned = UnsignedRemove {
            op_id,
            group_id,
            target_membership_id,
            actor_membership_id,
            deps: &deps,
            created_at_ms,
        };
        let sig = sign_canonical(
            &actor.signing_key(),
            "membership-remove",
            "actor",
            &unsigned,
        )?;
        Ok(Self::Remove(MembershipRemove {
            op_id,
            group_id,
            target_membership_id,
            actor_membership_id,
            deps,
            created_at_ms,
            signature: Signature64(sig),
        }))
    }

    /// 构造并签署主动退出记录。
    pub fn create_exit(
        group_id: GroupId,
        membership_id: MembershipId,
        member: &DeviceKeyMaterial,
        deps: Vec<Digest32>,
        created_at_ms: u64,
    ) -> ProtocolResult<Self> {
        check_deps_budget(&deps)?;
        let op_id = OperationId::random();
        let unsigned = UnsignedExit {
            op_id,
            group_id,
            membership_id,
            deps: &deps,
            created_at_ms,
        };
        let sig = sign_canonical(
            &member.signing_key(),
            "membership-exit",
            "member",
            &unsigned,
        )?;
        Ok(Self::Exit(MembershipExit {
            op_id,
            group_id,
            membership_id,
            deps,
            created_at_ms,
            signature: Signature64(sig),
        }))
    }
}

/// 已生效成员的运行期快照信息。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberInfo {
    /// 入组唯一标识。
    pub membership_id: MembershipId,
    /// 设备公开身份（含签名公钥和协商公钥）。
    pub identity: DevicePublicIdentity,
    /// 展示名称。
    pub display_name: String,
    /// 对应的加入或创世记录摘要（用于后续变更填写 `deps`）。
    pub record_digest: Digest32,
}

impl MemberInfo {
    /// 返回强类型 `DeviceId`。
    pub fn device_id(&self) -> DeviceId {
        DeviceId(self.identity.device_id)
    }
}

/// 隔离中的待确认加入记录（邀请人在并发中被移除，尚未获得存续成员补充认可）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantinedAdd {
    /// 对应的原始加入记录。
    pub record: MembershipAdd,
    /// 记录未签名规范摘要。
    pub digest: Digest32,
}

/// 对等设备组确定性求值后的成员视图。
#[derive(Debug, Clone)]
pub struct GroupState {
    /// 所属同步组标识。
    pub group_id: GroupId,
    /// 当前有效成员（`membership_id -> MemberInfo`）。
    pub active_members: BTreeMap<MembershipId, MemberInfo>,
    /// 历史上曾有效但已被移除或退出的入组标识集合（删除标记永久保留，防旧记录复活）。
    pub removed_memberships: BTreeSet<MembershipId>,
    /// 被隔离、待存续成员补充认可的新加入请求（绝不授予内容收发权限）。
    pub quarantined_adds: BTreeMap<MembershipId, QuarantinedAdd>,
    /// 当前状态所见的所有已验证记录摘要（作为下次发起新变更的因果前沿 `deps`）。
    pub frontier_digests: Vec<Digest32>,
}

impl GroupState {
    /// 判断指定 `membership_id` 当前是否有效。
    pub fn is_active(&self, membership_id: &MembershipId) -> bool {
        self.active_members.contains_key(membership_id)
    }

    /// 列出除自身 `self_membership_id` 外的所有当前有效成员。
    pub fn peer_members(&self, self_membership_id: &MembershipId) -> Vec<&MemberInfo> {
        self.active_members
            .iter()
            .filter(|(mid, _)| *mid != self_membership_id)
            .map(|(_, info)| info)
            .collect()
    }

    /// 获取用于构造下一条变更记录的有界因果依赖列表（不超过 `MAX_RECORD_DEPS`）。
    pub fn next_deps(&self) -> Vec<Digest32> {
        self.frontier_digests
            .iter()
            .take(MAX_RECORD_DEPS)
            .copied()
            .collect()
    }
}

/// 内部详细求值结果，供 [`evaluate_group_records`] 与 [`validate_incoming_records`] 复用。
struct DetailedGroupEval<'a> {
    state: GroupState,
    ever_authorized: BTreeMap<MembershipId, MemberInfo>,
    sig_verified_members: BTreeMap<MembershipId, MemberInfo>,
    sig_verified_adds: BTreeMap<MembershipId, (&'a MembershipAdd, Digest32)>,
    removal_causes: BTreeMap<MembershipId, Vec<Digest32>>,
    record_deps_map: BTreeMap<Digest32, Vec<Digest32>>,
}

/// 严格校验准备合入本机成员日志的新增记录集合，阻断任何验签失败、重复 `membership_id` 冲突或未经授权的伪造记录。
///
/// 仅在全部入站记录均合法且通过确定性状态机求值后返回合并后的 [`GroupState`]，
/// 供上层引擎在写入本地存储前执行强门禁拦截。
pub fn validate_incoming_records(
    existing: &[MembershipRecord],
    incoming: &[MembershipRecord],
) -> ProtocolResult<GroupState> {
    let existing_ops: BTreeSet<OperationId> =
        existing.iter().map(MembershipRecord::op_id).collect();
    let mut combined = Vec::with_capacity(existing.len() + incoming.len());
    combined.extend(existing.iter().cloned());
    combined.extend(incoming.iter().cloned());

    let detailed = evaluate_group_records_detailed(&combined)?;

    // 对本次新增的每条入站记录追加严格的授权前置门禁校验，杜绝已被移除或未授权成员的伪造记录落盘。
    for rec in incoming {
        if existing_ops.contains(&rec.op_id()) {
            continue;
        }
        let digest = rec.unsigned_digest()?;
        match rec {
            MembershipRecord::Genesis(_) => {}
            MembershipRecord::Add(add) => {
                if !detailed
                    .ever_authorized
                    .contains_key(&add.inviter_membership_id)
                {
                    return Err(ProtocolError::Unauthorized(
                        "未获授权或隔离中的成员无权邀请新成员".to_string(),
                    ));
                }
                if let Some(causes) = detailed.removal_causes.get(&add.inviter_membership_id) {
                    if causes
                        .iter()
                        .any(|c| causally_follows(digest, *c, &detailed.record_deps_map))
                    {
                        return Err(ProtocolError::Unauthorized(
                            "已被移除的成员无权继续邀请新成员".to_string(),
                        ));
                    }
                }
            }
            MembershipRecord::Remove(rem) => {
                if !detailed
                    .ever_authorized
                    .contains_key(&rem.actor_membership_id)
                {
                    return Err(ProtocolError::Unauthorized(
                        "未获授权或隔离中的成员无权签发移除记录".to_string(),
                    ));
                }
                let target_digest = detailed
                    .sig_verified_members
                    .get(&rem.target_membership_id)
                    .ok_or_else(|| {
                        ProtocolError::BindingMismatch("移除记录的目标成员不存在".to_string())
                    })?
                    .record_digest;
                if let Some(causes) = detailed.removal_causes.get(&rem.actor_membership_id) {
                    let post_removal = causes.iter().any(|c| {
                        causally_follows(digest, *c, &detailed.record_deps_map)
                            || causally_follows(target_digest, *c, &detailed.record_deps_map)
                    });
                    if post_removal {
                        return Err(ProtocolError::Unauthorized(
                            "已被移除的历史成员无权继续移除其他成员".to_string(),
                        ));
                    }
                }
            }
            MembershipRecord::Exit(ex) => {
                if !detailed.ever_authorized.contains_key(&ex.membership_id) {
                    return Err(ProtocolError::Unauthorized(
                        "未获授权成员无权签发退出记录".to_string(),
                    ));
                }
            }
            MembershipRecord::Approval(appr) => {
                let Some((target_add, target_digest)) =
                    detailed.sig_verified_adds.get(&appr.target_membership_id)
                else {
                    return Err(ProtocolError::BindingMismatch(
                        "补充认可记录指向不存在的加入记录".to_string(),
                    ));
                };
                if *target_digest != appr.target_add_digest {
                    return Err(ProtocolError::BindingMismatch(
                        "补充认可记录的 target_add_digest 与目标加入记录不匹配".to_string(),
                    ));
                }
                if appr.approver_membership_id == target_add.inviter_membership_id {
                    return Err(ProtocolError::Unauthorized(
                        "邀请人本人不能为自己发起的隔离加入记录签发补充认可".to_string(),
                    ));
                }
                if !detailed
                    .ever_authorized
                    .contains_key(&appr.approver_membership_id)
                {
                    return Err(ProtocolError::Unauthorized(
                        "未获授权成员无权签发补充认可".to_string(),
                    ));
                }
                if let Some(causes) = detailed.removal_causes.get(&appr.approver_membership_id) {
                    if causes
                        .iter()
                        .any(|c| causally_follows(digest, *c, &detailed.record_deps_map))
                    {
                        return Err(ProtocolError::Unauthorized(
                            "已被移除的成员无权签发补充认可".to_string(),
                        ));
                    }
                }
            }
        }
    }

    Ok(detailed.state)
}

/// 对任意顺序、允许重复的成员变更记录集合执行确定性验签与授权状态机求值。
///
/// 相同有效记录集合无论到达次序、重传次数或分批方式如何，均产生完全一致的 `GroupState`。
pub fn evaluate_group_records(records: &[MembershipRecord]) -> ProtocolResult<GroupState> {
    Ok(evaluate_group_records_detailed(records)?.state)
}

/// 执行完整成员变更状态机求值并返回中间授权与因果上下文。
fn evaluate_group_records_detailed(
    records: &[MembershipRecord],
) -> ProtocolResult<DetailedGroupEval<'_>> {
    if records.len() > MAX_MEMBERSHIP_LOG_RECORDS {
        return Err(ProtocolError::BudgetExceeded(format!(
            "成员记录总数 {} 超出上限 {MAX_MEMBERSHIP_LOG_RECORDS}",
            records.len()
        )));
    }

    // 1. 按 op_id 幂等去重并检测同 op_id 篡改冲突。
    let mut unique_by_op: BTreeMap<OperationId, &MembershipRecord> = BTreeMap::new();
    for rec in records {
        if let Some(prev) = unique_by_op.get(&rec.op_id()) {
            if *prev != rec {
                return Err(ProtocolError::ConflictingOperation(format!(
                    "相同 op_id {} 出现不同成员记录内容",
                    rec.op_id()
                )));
            }
            continue;
        }
        unique_by_op.insert(rec.op_id(), rec);
    }

    // 2. 定位并校验唯一合法的创世记录。
    let mut genesis_opt: Option<&MembershipGenesis> = None;
    for rec in unique_by_op.values() {
        if let MembershipRecord::Genesis(g) = rec {
            if genesis_opt.is_some() {
                return Err(ProtocolError::ConflictingOperation(
                    "检测到多条创世记录".to_string(),
                ));
            }
            verify_genesis(g)?;
            genesis_opt = Some(g);
        }
    }
    let genesis = genesis_opt.ok_or(ProtocolError::MissingGenesis)?;
    let group_id = genesis.group_id;
    let genesis_digest = MembershipRecord::Genesis(genesis.clone()).unsigned_digest()?;

    // 3. 按类型收集同组记录（错组记录、重复 membership_id 冲突与签名非法记录一律直接拒绝）。
    let mut adds: Vec<(&MembershipAdd, Digest32)> = Vec::new();
    let mut approvals: Vec<(&MembershipApproval, Digest32)> = Vec::new();
    let mut removes: Vec<(&MembershipRemove, Digest32)> = Vec::new();
    let mut exits: Vec<(&MembershipExit, Digest32)> = Vec::new();
    let mut seen_membership_ops: BTreeMap<MembershipId, OperationId> =
        BTreeMap::from([(genesis.membership_id, genesis.op_id)]);

    for rec in unique_by_op.values() {
        if rec.group_id() != group_id {
            return Err(ProtocolError::BindingMismatch(format!(
                "记录 {} 所属组 {} 与当前组 {} 不匹配",
                rec.op_id(),
                rec.group_id(),
                group_id
            )));
        }
        let digest = rec.unsigned_digest()?;
        match rec {
            MembershipRecord::Genesis(_) => {}
            MembershipRecord::Add(r) => {
                if let Some(prev_op) = seen_membership_ops.insert(r.membership_id, r.op_id) {
                    if prev_op != r.op_id {
                        return Err(ProtocolError::ConflictingOperation(format!(
                            "重复的 membership_id {} 出现在不同的成员记录 {} 与 {} 中",
                            r.membership_id, prev_op, r.op_id
                        )));
                    }
                }
                check_deps_budget(&r.deps)?;
                verify_add_subject_signature(r)?;
                adds.push((r, digest));
            }
            MembershipRecord::Approval(r) => {
                check_deps_budget(&r.deps)?;
                approvals.push((r, digest));
            }
            MembershipRecord::Remove(r) => {
                check_deps_budget(&r.deps)?;
                removes.push((r, digest));
            }
            MembershipRecord::Exit(r) => {
                check_deps_budget(&r.deps)?;
                exits.push((r, digest));
            }
        }
    }

    // 4. 构造创世基线成员表与因果依赖图。
    let genesis_member = MemberInfo {
        membership_id: genesis.membership_id,
        identity: genesis.subject,
        display_name: genesis.display_name.clone(),
        record_digest: genesis_digest,
    };

    // 因果可达性（用于判断某 Remove/Exit/Add 之间的因果先后关系）。
    let mut record_deps_map: BTreeMap<Digest32, Vec<Digest32>> = BTreeMap::new();
    for (r, d) in &adds {
        record_deps_map.insert(*d, r.deps.clone());
    }
    for (r, d) in &approvals {
        record_deps_map.insert(*d, r.deps.clone());
    }
    for (r, d) in &removes {
        record_deps_map.insert(*d, r.deps.clone());
    }
    for (r, d) in &exits {
        record_deps_map.insert(*d, r.deps.clone());
    }

    // 阶段 4a：严格展开并验证全部成员记录的密码学签名与基本因果约束，杜绝无效签名记录静默跳过。
    let mut sig_verified_adds: BTreeMap<MembershipId, (&MembershipAdd, Digest32)> = BTreeMap::new();
    let mut sig_verified_members: BTreeMap<MembershipId, MemberInfo> =
        BTreeMap::from([(genesis.membership_id, genesis_member.clone())]);
    loop {
        let mut progressed = false;
        for (add, digest) in &adds {
            if sig_verified_members.contains_key(&add.membership_id) {
                continue;
            }
            if let Some(inviter) = sig_verified_members.get(&add.inviter_membership_id) {
                verify_add_inviter_signature(add, &inviter.identity.signing_public_key)?;
                sig_verified_adds.insert(add.membership_id, (*add, *digest));
                sig_verified_members.insert(
                    add.membership_id,
                    MemberInfo {
                        membership_id: add.membership_id,
                        identity: add.subject,
                        display_name: add.display_name.clone(),
                        record_digest: *digest,
                    },
                );
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }
    if sig_verified_adds.len() != adds.len() {
        return Err(ProtocolError::Unauthorized(
            "存在邀请人未知或未连接到创世链的加入记录".to_string(),
        ));
    }

    // 严格校验全部 Remove / Exit / Approval 的签名与 Remove 对目标入组记录的因果依赖。
    let mut remove_actor_by_digest: BTreeMap<Digest32, MembershipId> = BTreeMap::new();
    for (rem, rem_digest) in &removes {
        let actor = sig_verified_members
            .get(&rem.actor_membership_id)
            .ok_or_else(|| ProtocolError::Unauthorized("移除记录的操作人不存在".to_string()))?;
        verify_remove_signature(rem, &actor.identity.signing_public_key)?;
        let target = sig_verified_members
            .get(&rem.target_membership_id)
            .ok_or_else(|| {
                ProtocolError::BindingMismatch("移除记录的目标成员不存在".to_string())
            })?;
        if !causally_follows(*rem_digest, target.record_digest, &record_deps_map) {
            return Err(ProtocolError::BindingMismatch(
                "移除记录缺少对目标入组或创世记录的因果依赖".to_string(),
            ));
        }
        remove_actor_by_digest.insert(*rem_digest, rem.actor_membership_id);
    }
    for (ex, _digest) in &exits {
        let member = sig_verified_members
            .get(&ex.membership_id)
            .ok_or_else(|| ProtocolError::Unauthorized("退出记录的成员不存在".to_string()))?;
        verify_exit_signature(ex, &member.identity.signing_public_key)?;
    }
    for (appr, _digest) in &approvals {
        let approver = sig_verified_members
            .get(&appr.approver_membership_id)
            .ok_or_else(|| ProtocolError::Unauthorized("补充认可记录的批准人不存在".to_string()))?;
        verify_approval_signature(appr, &approver.identity.signing_public_key)?;
    }

    // 阶段 4b：带「删除变更即从 {genesis} 重启」的有界不动点求值。
    // 每次 removal_causes 发生变化时，均必须从 {genesis} 重新计算 ever_authorized 与 surviving_approvers，
    // 彻底杜绝非创世成员的 Remove 收集前把并发 Add 提前永久转正的隔离绕过漏洞。
    let mut removal_causes: BTreeMap<MembershipId, Vec<Digest32>> = BTreeMap::new();
    let mut ever_authorized: BTreeMap<MembershipId, MemberInfo>;
    let mut accepted_digests: BTreeSet<Digest32>;
    let max_restarts = sig_verified_members.len().saturating_add(2);

    let mut restart_count = 0usize;
    loop {
        ever_authorized = BTreeMap::from([(genesis.membership_id, genesis_member.clone())]);
        accepted_digests = BTreeSet::from([genesis_digest]);

        // 内层固定点：基于当前 removal_causes 从 {genesis} 重新展开所有获授权成员。
        loop {
            let mut inner_progressed = false;

            // 基于最新 removal_causes 与当前 ever_authorized 重算存续批准人集合。
            let surviving_approvers: BTreeSet<MembershipId> = ever_authorized
                .keys()
                .filter(|mid| !removal_causes.contains_key(*mid))
                .copied()
                .collect();

            for (mid, (add, add_digest)) in &sig_verified_adds {
                if ever_authorized.contains_key(mid) {
                    continue;
                }
                if !ever_authorized.contains_key(&add.inviter_membership_id) {
                    continue;
                }

                let inviter_not_removed_before_add =
                    match removal_causes.get(&add.inviter_membership_id) {
                        None => true,
                        Some(causes) => causes.iter().all(|cause_digest| {
                            causally_follows(*cause_digest, *add_digest, &record_deps_map)
                                || remove_actor_by_digest.get(cause_digest) == Some(mid)
                        }),
                    };

                let mut matched_approval_digest = None;
                for (appr, appr_digest) in &approvals {
                    if appr.target_add_digest == *add_digest
                        && appr.target_membership_id == add.membership_id
                        && appr.approver_membership_id != add.inviter_membership_id
                        && surviving_approvers.contains(&appr.approver_membership_id)
                    {
                        matched_approval_digest = Some(*appr_digest);
                        break;
                    }
                }

                if inviter_not_removed_before_add || matched_approval_digest.is_some() {
                    if let Some(appr_digest) = matched_approval_digest {
                        accepted_digests.insert(appr_digest);
                    }
                    ever_authorized.insert(
                        *mid,
                        MemberInfo {
                            membership_id: add.membership_id,
                            identity: add.subject,
                            display_name: add.display_name.clone(),
                            record_digest: *add_digest,
                        },
                    );
                    accepted_digests.insert(*add_digest);
                    inner_progressed = true;
                }
            }

            if !inner_progressed {
                break;
            }
        }

        // 基于最新 ever_authorized 按因果优先与存续者优先规则裁决有效删除/退出记录。
        let next_removal_causes = resolve_effective_removals(
            &ever_authorized,
            &sig_verified_members,
            &removes,
            &exits,
            &record_deps_map,
        );

        if next_removal_causes == removal_causes || restart_count >= max_restarts {
            removal_causes = next_removal_causes;
            break;
        }
        removal_causes = next_removal_causes;
        restart_count += 1;
    }

    for causes in removal_causes.values() {
        for d in causes {
            accepted_digests.insert(*d);
        }
    }

    // 5. 最终有效成员 = 获授权成员 - 已被移除的入组标识；
    //    若并发邀请导致有效成员超过 MAX_GROUP_MEMBERS，按确定性顺序保留前 16 名，超额转入隔离区而非锁死全组。
    let removed_memberships: BTreeSet<MembershipId> = removal_causes.keys().copied().collect();
    let mut active_members = BTreeMap::new();
    for (mid, info) in &ever_authorized {
        if !removed_memberships.contains(mid) {
            active_members.insert(*mid, info.clone());
        }
    }

    let mut overflow_mids: BTreeSet<MembershipId> = BTreeSet::new();
    if active_members.len() > MAX_GROUP_MEMBERS {
        let mut ranked: Vec<(u8, u64, OperationId, MembershipId)> = active_members
            .keys()
            .map(|mid| {
                if *mid == genesis.membership_id {
                    (0u8, genesis.core.created_at_ms, genesis.op_id, *mid)
                } else {
                    let (add, _) = sig_verified_adds[mid];
                    (1u8, add.created_at_ms, add.op_id, *mid)
                }
            })
            .collect();
        ranked.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.cmp(&b.2))
        });
        for (_, _, _, mid) in ranked.into_iter().skip(MAX_GROUP_MEMBERS) {
            active_members.remove(&mid);
            overflow_mids.insert(mid);
        }
    }

    let mut quarantined_adds = BTreeMap::new();
    for (mid, (add, digest)) in &sig_verified_adds {
        let is_concurrent_quarantined = !ever_authorized.contains_key(mid)
            && ever_authorized.contains_key(&add.inviter_membership_id)
            && !removed_memberships.contains(mid);
        if is_concurrent_quarantined || overflow_mids.contains(mid) {
            quarantined_adds.insert(
                *mid,
                QuarantinedAdd {
                    record: (*add).clone(),
                    digest: *digest,
                },
            );
        }
    }

    // 计算因果前沿：所有已被接受、且未被其他已接受记录引用为依赖的摘要。
    let mut referenced: BTreeSet<Digest32> = BTreeSet::new();
    for d in &accepted_digests {
        if let Some(deps) = record_deps_map.get(d) {
            for dep in deps {
                referenced.insert(*dep);
            }
        }
    }
    let frontier_digests: Vec<Digest32> = accepted_digests
        .iter()
        .filter(|d| !referenced.contains(*d))
        .copied()
        .collect();

    Ok(DetailedGroupEval {
        state: GroupState {
            group_id,
            active_members,
            removed_memberships,
            quarantined_adds,
            frontier_digests,
        },
        ever_authorized,
        sig_verified_members,
        sig_verified_adds,
        removal_causes,
        record_deps_map,
    })
}

/// 在给定当前 `ever_authorized` 集合下，按因果先后与存续者优先规则裁决生效的移除与退出记录。
///
/// 核心保障：
/// - 已被移除的成员在因果上晚于其移除记录发出的 `Remove`，或针对在其移除之后才入组目标的 `Remove`，一律无效；
/// - 若 `actor` 存在被存续成员移除的有效删除记录，则该 `actor` 对存续成员的并发 `Remove` 无效；
/// - 若双方（或多方）真正互相并发移除且彼此均无其他存续者移除自己，仅允许因果更早入组方（或入组记录摘要更小者）胜出，
///   确保同步组永不被互踢清空，且单向移除（如 B 单独移除失窃的 A）100% 正常生效。
fn resolve_effective_removals(
    ever_authorized: &BTreeMap<MembershipId, MemberInfo>,
    sig_verified_members: &BTreeMap<MembershipId, MemberInfo>,
    removes: &[(&MembershipRemove, Digest32)],
    exits: &[(&MembershipExit, Digest32)],
    record_deps_map: &BTreeMap<Digest32, Vec<Digest32>>,
) -> BTreeMap<MembershipId, Vec<Digest32>> {
    let mut effective_causes: BTreeMap<MembershipId, Vec<Digest32>> = BTreeMap::new();
    let mut confirmed_removed: BTreeSet<MembershipId> = BTreeSet::new();

    // 1. 主动退出记录对退出者本人始终生效。
    for (ex, digest) in exits {
        if ever_authorized.contains_key(&ex.membership_id) {
            let entry = effective_causes.entry(ex.membership_id).or_default();
            if !entry.contains(digest) {
                entry.push(*digest);
            }
            confirmed_removed.insert(ex.membership_id);
        }
    }

    // 2. 初始候选 Remove 仅包含操作人位于 ever_authorized 中的记录。
    let mut active_candidates: Vec<(&MembershipRemove, Digest32)> = removes
        .iter()
        .copied()
        .filter(|(rem, _)| ever_authorized.contains_key(&rem.actor_membership_id))
        .collect();

    let mut confirmed_survivors: BTreeSet<MembershipId> = BTreeSet::new();
    let mut confirmed_remove_digests: BTreeSet<Digest32> = BTreeSet::new();

    loop {
        // 2a. 处理已被确认移除或退出的操作人遗留候选 Remove：
        //     - 因果晚于自身移除或目标入组晚于自身移除 -> 拒绝；
        //     - 严格因果早于自身全部移除/退出记录 -> 属于历史上已合法生效的移除，予以保留确认；
        //     - 否则属于被移除者发起的并发反杀 -> 拒绝。
        let mut newly_confirmed_historical = false;
        let mut filtered = Vec::with_capacity(active_candidates.len());
        for (rem, rem_digest) in active_candidates {
            if confirmed_remove_digests.contains(&rem_digest) {
                continue;
            }
            let target_digest = sig_verified_members[&rem.target_membership_id].record_digest;
            if let Some(actor_causes) = effective_causes.get(&rem.actor_membership_id) {
                let post_removal = actor_causes.iter().any(|c| {
                    causally_follows(rem_digest, *c, record_deps_map)
                        || causally_follows(target_digest, *c, record_deps_map)
                });
                if post_removal {
                    continue;
                }
                let strictly_before_actor_removal = actor_causes
                    .iter()
                    .all(|c| causally_follows(*c, rem_digest, record_deps_map));
                if strictly_before_actor_removal {
                    confirmed_remove_digests.insert(rem_digest);
                    let causes = effective_causes
                        .entry(rem.target_membership_id)
                        .or_default();
                    if !causes.contains(&rem_digest) {
                        causes.push(rem_digest);
                    }
                    confirmed_removed.insert(rem.target_membership_id);
                    newly_confirmed_historical = true;
                }
                continue;
            }
            filtered.push((rem, rem_digest));
        }
        active_candidates = filtered;
        if newly_confirmed_historical {
            continue;
        }
        if active_candidates.is_empty() {
            break;
        }

        // 2b. 找出所有尚未被移除、且当前没有任何“非因果从属”剩余候选 Remove 指向自己的成员，
        //     确认为存续者并执行其移除指令。
        //     注意：若候选 Remove 本身（或其目标入组记录）因果晚于另一条针对该 actor 的候选 Remove，
        //     则它属于被移除后的报复性删除，绝不能阻挡前序移除者成为存续者。
        let targeted_now: BTreeSet<MembershipId> = active_candidates
            .iter()
            .filter(|(rem, rem_digest)| {
                if rem.actor_membership_id == rem.target_membership_id {
                    return false;
                }
                let target_digest = sig_verified_members[&rem.target_membership_id].record_digest;
                let causally_after_own_removal =
                    active_candidates.iter().any(|(other_rem, other_digest)| {
                        other_rem.target_membership_id == rem.actor_membership_id
                            && (causally_follows(*rem_digest, *other_digest, record_deps_map)
                                || causally_follows(target_digest, *other_digest, record_deps_map))
                    });
                !causally_after_own_removal
            })
            .map(|(rem, _)| rem.target_membership_id)
            .collect();

        let mut progressed = false;
        for mid in ever_authorized.keys() {
            if !confirmed_removed.contains(mid)
                && !targeted_now.contains(mid)
                && confirmed_survivors.insert(*mid)
            {
                progressed = true;
            }
        }

        let mut remaining = Vec::with_capacity(active_candidates.len());
        for (rem, rem_digest) in active_candidates {
            if confirmed_survivors.contains(&rem.actor_membership_id) {
                confirmed_remove_digests.insert(rem_digest);
                let causes = effective_causes
                    .entry(rem.target_membership_id)
                    .or_default();
                if !causes.contains(&rem_digest) {
                    causes.push(rem_digest);
                }
                confirmed_removed.insert(rem.target_membership_id);
                progressed = true;
            } else {
                remaining.push((rem, rem_digest));
            }
        }
        active_candidates = remaining;

        if progressed {
            continue;
        }

        // 2c. 剩余候选 Remove 形成真正的并发互踢环：按因果入组最早（无因果顺序时取入组记录摘要更小者）确定性裁决胜出方。
        let involved_actors: BTreeSet<MembershipId> = active_candidates
            .iter()
            .map(|(rem, _)| rem.actor_membership_id)
            .collect();
        if let Some(winner) =
            select_earliest_member(&involved_actors, ever_authorized, record_deps_map)
        {
            active_candidates.retain(|(rem, _)| {
                rem.target_membership_id != winner || rem.actor_membership_id == winner
            });
            confirmed_survivors.insert(winner);
        } else {
            break;
        }
    }

    effective_causes
}

/// 在并发互踢参与方中按「因果更早入组优先，无因果先后时入组记录摘要更小优先」确定性选出胜出成员。
fn select_earliest_member(
    candidates: &BTreeSet<MembershipId>,
    ever_authorized: &BTreeMap<MembershipId, MemberInfo>,
    record_deps_map: &BTreeMap<Digest32, Vec<Digest32>>,
) -> Option<MembershipId> {
    let mut minimal: Vec<(Digest32, MembershipId)> = Vec::new();
    for &mid in candidates {
        let Some(info) = ever_authorized.get(&mid) else {
            continue;
        };
        let has_earlier_in_set = candidates.iter().any(|&other| {
            other != mid
                && ever_authorized.get(&other).is_some_and(|other_info| {
                    causally_follows(
                        info.record_digest,
                        other_info.record_digest,
                        record_deps_map,
                    )
                })
        });
        if !has_earlier_in_set {
            minimal.push((info.record_digest, mid));
        }
    }
    if minimal.is_empty() {
        candidates
            .iter()
            .filter_map(|&mid| {
                ever_authorized
                    .get(&mid)
                    .map(|info| (info.record_digest, mid))
            })
            .min_by_key(|(d, _)| *d)
            .map(|(_, mid)| mid)
    } else {
        minimal
            .into_iter()
            .min_by_key(|(d, _)| *d)
            .map(|(_, mid)| mid)
    }
}

/// 校验依赖数组长度不超过安全预算。
fn check_deps_budget(deps: &[Digest32]) -> ProtocolResult<()> {
    if deps.len() > MAX_RECORD_DEPS {
        return Err(ProtocolError::BudgetExceeded(format!(
            "单条记录依赖数 {} 超过上限 {MAX_RECORD_DEPS}",
            deps.len()
        )));
    }
    Ok(())
}

/// 在有界 DAG 上检查 `later` 是否因果上晚于（直接或间接依赖）`earlier`。
fn causally_follows(
    later: Digest32,
    earlier: Digest32,
    deps_map: &BTreeMap<Digest32, Vec<Digest32>>,
) -> bool {
    let mut stack = vec![later];
    let mut visited = BTreeSet::new();
    while let Some(curr) = stack.pop() {
        if !visited.insert(curr) {
            continue;
        }
        if let Some(deps) = deps_map.get(&curr) {
            for dep in deps {
                if *dep == earlier {
                    return true;
                }
                stack.push(*dep);
            }
        }
    }
    false
}

/// 校验创世记录的版本、组 ID 派生与自签名。
fn verify_genesis(g: &MembershipGenesis) -> ProtocolResult<()> {
    if g.core.version != PROTOCOL_VERSION {
        return Err(ProtocolError::VersionIncompatible(g.core.version.clone()));
    }
    g.subject.verify_binding()?;
    if g.core.founder_signing_key != g.subject.signing_public_key {
        return Err(ProtocolError::BindingMismatch(
            "创世公钥与创始成员身份不一致".to_string(),
        ));
    }
    let derived = g.core.derive_group_id()?;
    if derived != g.group_id {
        return Err(ProtocolError::BindingMismatch(
            "group_id 与创世核心派生值不一致".to_string(),
        ));
    }
    let unsigned = UnsignedGenesis {
        op_id: g.op_id,
        group_id: g.group_id,
        membership_id: g.membership_id,
        subject: &g.subject,
        display_name: &g.display_name,
        core: &g.core,
    };
    verify_canonical(
        &g.subject.signing_public_key,
        "membership-genesis",
        "subject",
        &unsigned,
        &g.subject_signature.0,
    )?;
    Ok(())
}

/// 校验被邀请方对 `MembershipAdd` 的自签名与公钥绑定。
fn verify_add_subject_signature(r: &MembershipAdd) -> ProtocolResult<()> {
    r.subject.verify_binding()?;
    if derive_device_id(&r.subject.signing_public_key) != r.subject.device_id {
        return Err(ProtocolError::BindingMismatch(
            "被邀请设备 device_id 绑定无效".to_string(),
        ));
    }
    let unsigned = UnsignedAdd {
        op_id: r.op_id,
        group_id: r.group_id,
        membership_id: r.membership_id,
        subject: &r.subject,
        display_name: &r.display_name,
        inviter_membership_id: r.inviter_membership_id,
        deps: &r.deps,
        created_at_ms: r.created_at_ms,
    };
    verify_canonical(
        &r.subject.signing_public_key,
        "membership-add",
        "subject",
        &unsigned,
        &r.subject_signature.0,
    )?;
    Ok(())
}

/// 校验邀请方对 `MembershipAdd` 的签名。
fn verify_add_inviter_signature(r: &MembershipAdd, inviter_pk: &[u8; 32]) -> ProtocolResult<()> {
    let unsigned = UnsignedAdd {
        op_id: r.op_id,
        group_id: r.group_id,
        membership_id: r.membership_id,
        subject: &r.subject,
        display_name: &r.display_name,
        inviter_membership_id: r.inviter_membership_id,
        deps: &r.deps,
        created_at_ms: r.created_at_ms,
    };
    verify_canonical(
        inviter_pk,
        "membership-add",
        "inviter",
        &unsigned,
        &r.inviter_signature.0,
    )?;
    Ok(())
}

/// 校验存续成员的补充认可签名。
fn verify_approval_signature(r: &MembershipApproval, approver_pk: &[u8; 32]) -> ProtocolResult<()> {
    let unsigned = UnsignedApproval {
        op_id: r.op_id,
        group_id: r.group_id,
        target_add_digest: r.target_add_digest,
        target_membership_id: r.target_membership_id,
        approver_membership_id: r.approver_membership_id,
        deps: &r.deps,
        created_at_ms: r.created_at_ms,
    };
    verify_canonical(
        approver_pk,
        "membership-approval",
        "approver",
        &unsigned,
        &r.signature.0,
    )?;
    Ok(())
}

/// 校验移除记录的操作人签名。
fn verify_remove_signature(r: &MembershipRemove, actor_pk: &[u8; 32]) -> ProtocolResult<()> {
    let unsigned = UnsignedRemove {
        op_id: r.op_id,
        group_id: r.group_id,
        target_membership_id: r.target_membership_id,
        actor_membership_id: r.actor_membership_id,
        deps: &r.deps,
        created_at_ms: r.created_at_ms,
    };
    verify_canonical(
        actor_pk,
        "membership-remove",
        "actor",
        &unsigned,
        &r.signature.0,
    )?;
    Ok(())
}

/// 校验退出记录的本人签名。
fn verify_exit_signature(r: &MembershipExit, member_pk: &[u8; 32]) -> ProtocolResult<()> {
    let unsigned = UnsignedExit {
        op_id: r.op_id,
        group_id: r.group_id,
        membership_id: r.membership_id,
        deps: &r.deps,
        created_at_ms: r.created_at_ms,
    };
    verify_canonical(
        member_pk,
        "membership-exit",
        "member",
        &unsigned,
        &r.signature.0,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn extract_mid(rec: &MembershipRecord) -> MembershipId {
        match rec {
            MembershipRecord::Genesis(g) => g.membership_id,
            MembershipRecord::Add(a) => a.membership_id,
            _ => panic!("期望 Genesis 或 Add"),
        }
    }

    #[test]
    fn peer_equality_order_independence_and_rejoin_with_new_membership_id() {
        let a = DeviceKeyMaterial::generate();
        let b = DeviceKeyMaterial::generate();
        let c = DeviceKeyMaterial::generate();

        // A 创世 -> A 邀请 B -> B 邀请 C（平等权限，不需要唯一管理设备）
        let g_a = MembershipRecord::create_genesis(&a, "Mac-A", 1_000).unwrap();
        let gid = g_a.group_id();
        let mid_a = extract_mid(&g_a);
        let d_ga = g_a.unsigned_digest().unwrap();

        let add_b =
            MembershipRecord::create_add(gid, mid_a, &a, &b, "Win-B", vec![d_ga], 2_000).unwrap();
        let mid_b = extract_mid(&add_b);
        let d_add_b = add_b.unsigned_digest().unwrap();

        let add_c1 =
            MembershipRecord::create_add(gid, mid_b, &b, &c, "Phone-C", vec![d_add_b], 3_000)
                .unwrap();
        let mid_c1 = extract_mid(&add_c1);
        let d_add_c1 = add_c1.unsigned_digest().unwrap();

        // A 删除 C 的旧入组 ID c1，同时 B 与 C 完成新一轮配对生成 c2。
        let rem_c1 =
            MembershipRecord::create_remove(gid, mid_c1, mid_a, &a, vec![d_add_c1], 4_000).unwrap();
        let add_c2 =
            MembershipRecord::create_add(gid, mid_b, &b, &c, "Phone-C", vec![d_add_b], 4_500)
                .unwrap();
        let mid_c2 = extract_mid(&add_c2);

        // 故意乱序且包含重复记录，求值结果必须完全一致：c1 失效，c2 生效！
        let shuffled = vec![
            add_c2.clone(),
            rem_c1.clone(),
            add_c1.clone(),
            add_b.clone(),
            g_a.clone(),
            rem_c1.clone(),
        ];
        let state = evaluate_group_records(&shuffled).unwrap();
        assert!(state.is_active(&mid_a));
        assert!(state.is_active(&mid_b));
        assert!(!state.is_active(&mid_c1));
        assert!(state.removed_memberships.contains(&mid_c1));
        assert!(state.is_active(&mid_c2));
    }

    #[test]
    fn concurrent_remove_quarantines_new_invite_until_survivor_approves() {
        let a = DeviceKeyMaterial::generate();
        let b = DeviceKeyMaterial::generate();
        let d = DeviceKeyMaterial::generate();

        let g_a = MembershipRecord::create_genesis(&a, "Mac-A", 1_000).unwrap();
        let gid = g_a.group_id();
        let mid_a = extract_mid(&g_a);
        let d_ga = g_a.unsigned_digest().unwrap();

        let add_b =
            MembershipRecord::create_add(gid, mid_a, &a, &b, "Win-B", vec![d_ga], 2_000).unwrap();
        let mid_b = extract_mid(&add_b);
        let d_add_b = add_b.unsigned_digest().unwrap();

        // 并发冲突：A 移除 B（deps 只看到 add_b），同时 B 邀请 D（deps 也只看到 add_b）。
        let rem_b =
            MembershipRecord::create_remove(gid, mid_b, mid_a, &a, vec![d_add_b], 3_000).unwrap();
        let add_d =
            MembershipRecord::create_add(gid, mid_b, &b, &d, "iPad-D", vec![d_add_b], 3_000)
                .unwrap();
        let mid_d = extract_mid(&add_d);

        // 尚未补充认可前：D 必须被隔离，不能进入有效成员。
        let state_before =
            evaluate_group_records(&[g_a.clone(), add_b.clone(), rem_b.clone(), add_d.clone()])
                .unwrap();
        assert!(state_before.is_active(&mid_a));
        assert!(!state_before.is_active(&mid_b));
        assert!(!state_before.is_active(&mid_d));
        assert!(state_before.quarantined_adds.contains_key(&mid_d));

        // 存续有效成员 A 审核并补充认可 D 后，D 合法转正生效。
        let MembershipRecord::Add(ref add_d_inner) = add_d else {
            unreachable!()
        };
        let appr_d = MembershipRecord::create_approval(
            gid,
            add_d_inner,
            mid_a,
            &a,
            state_before.next_deps(),
            4_000,
        )
        .unwrap();

        let state_after = evaluate_group_records(&[g_a, add_b, rem_b, add_d, appr_d]).unwrap();
        assert!(state_after.is_active(&mid_d));
        assert!(!state_after.quarantined_adds.contains_key(&mid_d));
    }

    #[test]
    fn mutual_removal_deterministically_keeps_earlier_joiner_and_never_empties_group() {
        let a = DeviceKeyMaterial::generate();
        let b = DeviceKeyMaterial::generate();
        let c = DeviceKeyMaterial::generate();

        let g_a = MembershipRecord::create_genesis(&a, "A", 1_000).unwrap();
        let gid = g_a.group_id();
        let mid_a = extract_mid(&g_a);
        let d_ga = g_a.unsigned_digest().unwrap();

        let add_b =
            MembershipRecord::create_add(gid, mid_a, &a, &b, "B", vec![d_ga], 2_000).unwrap();
        let mid_b = extract_mid(&add_b);
        let d_b = add_b.unsigned_digest().unwrap();

        let add_c =
            MembershipRecord::create_add(gid, mid_a, &a, &c, "C", vec![d_b], 2_500).unwrap();
        let mid_c = extract_mid(&add_c);
        let d_c = add_c.unsigned_digest().unwrap();

        // A 和 B 互相并发移除：A 因果入组早于 B，因此仅 A 移除 B 生效，A 与 C 均存续（组永不被清空）。
        let rem_b =
            MembershipRecord::create_remove(gid, mid_b, mid_a, &a, vec![d_c], 3_000).unwrap();
        let rem_a =
            MembershipRecord::create_remove(gid, mid_a, mid_b, &b, vec![d_c], 3_000).unwrap();

        let state = evaluate_group_records(&[
            g_a.clone(),
            add_b.clone(),
            add_c,
            rem_b.clone(),
            rem_a.clone(),
        ])
        .unwrap();
        assert!(state.is_active(&mid_a));
        assert!(!state.is_active(&mid_b));
        assert!(state.is_active(&mid_c));

        // 2 人组互踢场景同样保证因果更早入组方 A 存续，不会清空整个同步组。
        let rem_b_2 =
            MembershipRecord::create_remove(gid, mid_b, mid_a, &a, vec![d_b], 3_000).unwrap();
        let rem_a_2 =
            MembershipRecord::create_remove(gid, mid_a, mid_b, &b, vec![d_b], 3_000).unwrap();
        let state_2 = evaluate_group_records(&[g_a, add_b, rem_b_2, rem_a_2]).unwrap();
        assert!(state_2.is_active(&mid_a));
        assert!(!state_2.is_active(&mid_b));
    }

    /// 构造指定 `membership_id` 的双签 `Add` 记录（用于复现依赖 BTreeMap 字典序的边界回归）。
    #[allow(clippy::too_many_arguments)]
    fn create_add_with_mid(
        group_id: GroupId,
        membership_id: MembershipId,
        inviter_membership_id: MembershipId,
        inviter: &DeviceKeyMaterial,
        subject_keys: &DeviceKeyMaterial,
        display_name: &str,
        deps: Vec<Digest32>,
        created_at_ms: u64,
    ) -> MembershipRecord {
        let subject = subject_keys.public_identity();
        let op_id = OperationId::random();
        let unsigned = UnsignedAdd {
            op_id,
            group_id,
            membership_id,
            subject: &subject,
            display_name,
            inviter_membership_id,
            deps: &deps,
            created_at_ms,
        };
        let inviter_sig = sign_canonical(
            &inviter.signing_key(),
            "membership-add",
            "inviter",
            &unsigned,
        )
        .unwrap();
        let subject_sig = sign_canonical(
            &subject_keys.signing_key(),
            "membership-add",
            "subject",
            &unsigned,
        )
        .unwrap();
        MembershipRecord::Add(MembershipAdd {
            op_id,
            group_id,
            membership_id,
            subject,
            display_name: display_name.to_string(),
            inviter_membership_id,
            deps,
            created_at_ms,
            inviter_signature: Signature64(inviter_sig),
            subject_signature: Signature64(subject_sig),
        })
    }

    #[test]
    fn p0_1_concurrent_remove_isolation_holds_for_same_level_and_deep_chain_regardless_of_mid_order(
    ) {
        // 1. 同层回归：强制 mid_D > mid_B，验证 A 移除 B 同时 B 并发加 D 时，D 绝不会被提前转正。
        let a = DeviceKeyMaterial::generate();
        let b = DeviceKeyMaterial::generate();
        let c = DeviceKeyMaterial::generate();
        let d = DeviceKeyMaterial::generate();

        let g_a = MembershipRecord::create_genesis(&a, "A", 1_000).unwrap();
        let gid = g_a.group_id();
        let mid_a = extract_mid(&g_a);
        let d_ga = g_a.unsigned_digest().unwrap();

        let mid_b = MembershipId([0x10; 16]);
        let mid_c = MembershipId([0x20; 16]);
        let mid_d = MembershipId([0xF0; 16]); // 故意大于 mid_b 和 mid_c

        let add_b = create_add_with_mid(gid, mid_b, mid_a, &a, &b, "B", vec![d_ga], 2_000);
        let d_add_b = add_b.unsigned_digest().unwrap();

        let add_d_same =
            create_add_with_mid(gid, mid_d, mid_b, &b, &d, "D-Same", vec![d_add_b], 3_000);
        let rem_b_by_a =
            MembershipRecord::create_remove(gid, mid_b, mid_a, &a, vec![d_add_b], 3_000).unwrap();

        let state_same =
            evaluate_group_records(&[add_d_same.clone(), rem_b_by_a, add_b.clone(), g_a.clone()])
                .unwrap();
        assert!(state_same.is_active(&mid_a));
        assert!(!state_same.is_active(&mid_b));
        assert!(
            !state_same.is_active(&mid_d),
            "同层 mid_D > mid_B 必须被隔离"
        );
        assert!(state_same.quarantined_adds.contains_key(&mid_d));

        // 2. 深层回归：A -> B -> C，非创世成员 C 移除 B，同时 B 并发加 D（mid_D > mid_B）。
        //    旧实现会在收集 C 的 Remove(B) 之前把 D 永久塞入 ever_authorized，现必须从 {genesis} 重启隔离 D。
        let add_c = create_add_with_mid(gid, mid_c, mid_b, &b, &c, "C", vec![d_add_b], 2_500);
        let d_add_c = add_c.unsigned_digest().unwrap();
        let rem_b_by_c =
            MembershipRecord::create_remove(gid, mid_b, mid_c, &c, vec![d_add_c], 3_000).unwrap();
        let add_d_deep =
            create_add_with_mid(gid, mid_d, mid_b, &b, &d, "D-Deep", vec![d_add_b], 3_000);

        let state_deep =
            evaluate_group_records(&[add_d_deep, rem_b_by_c, add_c, add_b, g_a]).unwrap();
        assert!(state_deep.is_active(&mid_a));
        assert!(!state_deep.is_active(&mid_b));
        assert!(
            state_deep.is_active(&mid_c),
            "C 早于移除 B 入组且是移除者，必须存续"
        );
        assert!(
            !state_deep.is_active(&mid_d),
            "深层 C 移除 B 且 B 并发加 D 时，D 绝不能绕过隔离"
        );
        assert!(state_deep.quarantined_adds.contains_key(&mid_d));
    }

    #[test]
    fn p0_2_rejects_empty_deps_post_removal_and_retaliatory_removes_while_keeping_unilateral() {
        let a = DeviceKeyMaterial::generate();
        let b = DeviceKeyMaterial::generate();
        let c = DeviceKeyMaterial::generate();
        let d = DeviceKeyMaterial::generate();

        let g_a = MembershipRecord::create_genesis(&a, "A", 1_000).unwrap();
        let gid = g_a.group_id();
        let mid_a = extract_mid(&g_a);
        let d_ga = g_a.unsigned_digest().unwrap();

        let add_b =
            MembershipRecord::create_add(gid, mid_a, &a, &b, "B", vec![d_ga], 2_000).unwrap();
        let mid_b = extract_mid(&add_b);
        let d_b = add_b.unsigned_digest().unwrap();

        let add_c =
            MembershipRecord::create_add(gid, mid_a, &a, &c, "C", vec![d_b], 2_500).unwrap();
        let mid_c = extract_mid(&add_c);
        let d_c = add_c.unsigned_digest().unwrap();

        // 1. 合法单向移除：B 单独移除失窃的创世成员 A 必须 100% 正常工作。
        let unilateral_rem_a =
            MembershipRecord::create_remove(gid, mid_a, mid_b, &b, vec![d_b], 3_000).unwrap();
        let state_uni =
            evaluate_group_records(&[g_a.clone(), add_b.clone(), unilateral_rem_a]).unwrap();
        assert!(
            !state_uni.is_active(&mid_a),
            "B 合法单向移除失窃 A 必须生效"
        );
        assert!(state_uni.is_active(&mid_b));

        // 2. 空 deps 伪造删除必须被拒绝。
        let empty_deps_rem =
            MembershipRecord::create_remove(gid, mid_b, mid_a, &a, vec![], 3_000).unwrap();
        assert!(evaluate_group_records(&[g_a.clone(), add_b.clone(), empty_deps_rem]).is_err());

        // 3. 存续者保护：C 移除 B，同时 B 并发尝试移除 A -> B 被存续者 C 移除，B 对 A 的并发移除无效。
        let rem_b_by_c =
            MembershipRecord::create_remove(gid, mid_b, mid_c, &c, vec![d_c], 3_000).unwrap();
        let d_rem_b = rem_b_by_c.unsigned_digest().unwrap();
        let concurrent_rem_a_by_b =
            MembershipRecord::create_remove(gid, mid_a, mid_b, &b, vec![d_c], 3_000).unwrap();
        let state_prot = evaluate_group_records(&[
            g_a.clone(),
            add_b.clone(),
            add_c.clone(),
            rem_b_by_c.clone(),
            concurrent_rem_a_by_b,
        ])
        .unwrap();
        assert!(
            state_prot.is_active(&mid_a),
            "被存续者 C 移除的 B 不能并发反杀 A"
        );
        assert!(state_prot.is_active(&mid_c));
        assert!(!state_prot.is_active(&mid_b));

        // 4. 已被移除的历史成员 B 事后继续踢人（rem 因果晚于 rem_b）-> 无效，且 validate_incoming_records 直接阻断。
        let post_rem_c_by_b =
            MembershipRecord::create_remove(gid, mid_c, mid_b, &b, vec![d_rem_b], 4_000).unwrap();
        let base_after_rem = vec![
            g_a.clone(),
            add_b.clone(),
            add_c.clone(),
            rem_b_by_c.clone(),
        ];
        let state_post = evaluate_group_records(&[
            g_a.clone(),
            add_b.clone(),
            add_c.clone(),
            rem_b_by_c.clone(),
            post_rem_c_by_b.clone(),
        ])
        .unwrap();
        assert!(state_post.is_active(&mid_c));
        assert!(validate_incoming_records(&base_after_rem, &[post_rem_c_by_b]).is_err());

        // 5. B 被移除后 A 新加入 D（add_d 因果晚于 rem_b），B 伪造 Remove(D) 只填 deps=[add_d] -> 仍被拒绝。
        let add_d =
            MembershipRecord::create_add(gid, mid_a, &a, &d, "D", vec![d_rem_b], 5_000).unwrap();
        let mid_d = extract_mid(&add_d);
        let d_d = add_d.unsigned_digest().unwrap();
        let rem_d_by_removed_b =
            MembershipRecord::create_remove(gid, mid_d, mid_b, &b, vec![d_d], 6_000).unwrap();
        let state_post_target = evaluate_group_records(&[
            g_a,
            add_b,
            add_c,
            rem_b_by_c,
            add_d.clone(),
            rem_d_by_removed_b.clone(),
        ])
        .unwrap();
        assert!(state_post_target.is_active(&mid_d));
        let mut with_d = base_after_rem;
        with_d.push(add_d);
        assert!(validate_incoming_records(&with_d, &[rem_d_by_removed_b]).is_err());
    }

    #[test]
    fn p0_6_validate_incoming_rejects_bad_signatures_and_duplicate_membership_id() {
        let a = DeviceKeyMaterial::generate();
        let b = DeviceKeyMaterial::generate();
        let c = DeviceKeyMaterial::generate();

        let g_a = MembershipRecord::create_genesis(&a, "A", 1_000).unwrap();
        let gid = g_a.group_id();
        let mid_a = extract_mid(&g_a);
        let d_ga = g_a.unsigned_digest().unwrap();

        let add_b =
            MembershipRecord::create_add(gid, mid_a, &a, &b, "B", vec![d_ga], 2_000).unwrap();
        let mid_b = extract_mid(&add_b);
        let d_b = add_b.unsigned_digest().unwrap();

        // 1. 篡改 Remove 签名必须报错阻断，绝不静默忽略。
        let mut bad_rem =
            MembershipRecord::create_remove(gid, mid_b, mid_a, &a, vec![d_b], 3_000).unwrap();
        if let MembershipRecord::Remove(ref mut r) = bad_rem {
            r.signature.0[0] ^= 0xFF;
        }
        assert!(validate_incoming_records(&[g_a.clone(), add_b.clone()], &[bad_rem]).is_err());

        // 2. 篡改 Add 邀请人签名必须报错阻断。
        let mut bad_add =
            MembershipRecord::create_add(gid, mid_a, &a, &c, "C", vec![d_b], 3_000).unwrap();
        if let MembershipRecord::Add(ref mut r) = bad_add {
            r.inviter_signature.0[0] ^= 0xFF;
        }
        assert!(validate_incoming_records(&[g_a.clone(), add_b.clone()], &[bad_add]).is_err());

        // 3. 不同 op_id 复用同一个 membership_id 必须报冲突错误。
        let dup_mid_add =
            create_add_with_mid(gid, mid_b, mid_a, &a, &c, "Fake-B", vec![d_b], 3_000);
        assert!(validate_incoming_records(&[g_a, add_b], &[dup_mid_add]).is_err());
    }

    #[test]
    fn p1_8_concurrent_invites_exceeding_max_members_quarantine_overflow_without_deadlock() {
        let founder = DeviceKeyMaterial::generate();
        let g = MembershipRecord::create_genesis(&founder, "Founder", 1_000).unwrap();
        let gid = g.group_id();
        let mid_founder = extract_mid(&g);
        let d_g = g.unsigned_digest().unwrap();

        // 创世成员 + 16 个并发邀请 = 17 人（超出 MAX_GROUP_MEMBERS=16）。
        let mut records = vec![g];
        let mut invited_mids = Vec::new();
        for i in 0..MAX_GROUP_MEMBERS {
            let dev = DeviceKeyMaterial::generate();
            let add = MembershipRecord::create_add(
                gid,
                mid_founder,
                &founder,
                &dev,
                format!("Peer-{i}"),
                vec![d_g],
                2_000 + i as u64,
            )
            .unwrap();
            invited_mids.push(extract_mid(&add));
            records.push(add);
        }

        let state = evaluate_group_records(&records).expect("17 人并发合并不得返回错误锁死状态机");
        assert_eq!(state.active_members.len(), MAX_GROUP_MEMBERS);
        assert!(state.is_active(&mid_founder));
        // 最晚的第 17 人被确定性转入隔离区，其余 15 名受邀者活跃。
        let overflow_mid = *invited_mids.last().unwrap();
        assert!(!state.is_active(&overflow_mid));
        assert!(state.quarantined_adds.contains_key(&overflow_mid));

        // 乱序输入求值结果必须完全一致。
        let mut reversed = records.clone();
        reversed.reverse();
        let state_rev = evaluate_group_records(&reversed).unwrap();
        assert_eq!(
            state.active_members.keys().collect::<Vec<_>>(),
            state_rev.active_members.keys().collect::<Vec<_>>()
        );
        assert_eq!(
            state.quarantined_adds.keys().collect::<Vec<_>>(),
            state_rev.quarantined_adds.keys().collect::<Vec<_>>()
        );
    }
}
